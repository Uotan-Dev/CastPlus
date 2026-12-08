use crate::config::ReceiverConfig;
use crate::discovery;
use crate::observer::{Observer, ReceiverEvent};
use crate::session::{self, SessionCommand};
use crate::sink::MediaSinkFactory;
use crate::uibc::Key;
use std::io::{self, ErrorKind};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver as MpscReceiver, Sender};
use std::thread;
use std::time::Duration;

#[derive(Clone)]
pub struct Controller {
    commands: Sender<SessionCommand>,
    shutdown: Arc<AtomicBool>,
}

impl Controller {
    pub fn send_key(&self, key: Key) -> bool {
        self.commands.send(SessionCommand::Key(key)).is_ok()
    }

    pub fn stop_session(&self) -> bool {
        self.commands.send(SessionCommand::Stop).is_ok()
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.commands.send(SessionCommand::Stop);
    }
}

pub struct ControlChannel {
    commands: MpscReceiver<SessionCommand>,
    shutdown: Arc<AtomicBool>,
}

pub fn control_channel() -> (Controller, ControlChannel) {
    let (commands, rx) = mpsc::channel();
    let shutdown = Arc::new(AtomicBool::new(false));
    (
        Controller {
            commands,
            shutdown: Arc::clone(&shutdown),
        },
        ControlChannel {
            commands: rx,
            shutdown,
        },
    )
}

pub struct CastPlusReceiver {
    config: ReceiverConfig,
    sink_factory: Arc<dyn MediaSinkFactory>,
    observer: Arc<dyn Observer>,
}

impl CastPlusReceiver {
    pub fn new(
        config: ReceiverConfig,
        sink_factory: Arc<dyn MediaSinkFactory>,
        observer: Arc<dyn Observer>,
    ) -> Result<Self, &'static str> {
        config.validate()?;
        Ok(Self {
            config,
            sink_factory,
            observer,
        })
    }

    pub fn run(self, mut control: ControlChannel) -> io::Result<()> {
        let listener = TcpListener::bind((self.config.local_ip, session::PORT))?;
        listener.set_nonblocking(true)?;
        let mut packets = discovery::build_packets(
            self.config.local_ip,
            self.config.phone_ip,
            &self.config.identity.display_name,
        )?;

        self.observer.on_event(ReceiverEvent::Listening {
            local_ip: self.config.local_ip,
            phone_ip: self.config.phone_ip,
            display_name: self.config.identity.display_name.clone(),
            discovery_port: discovery::PORT,
            session_port: session::PORT,
        });

        let session_config = self.config.clone();
        let session_observer = Arc::clone(&self.observer);
        let session_sink_factory = Arc::clone(&self.sink_factory);
        let session_shutdown = Arc::clone(&control.shutdown);
        let local_id = packets.local_id;

        thread::scope(|scope| {
            scope.spawn(move || {
                while !session_shutdown.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            if peer.ip() != session_config.phone_ip {
                                continue;
                            }
                            if let Err(error) = stream.set_nonblocking(false).and_then(|()| {
                                session::cast(
                                    stream,
                                    &session_config,
                                    local_id.as_bytes(),
                                    &mut control.commands,
                                    session_sink_factory.as_ref(),
                                    &session_observer,
                                )
                            }) {
                                session_observer.on_event(ReceiverEvent::SessionError {
                                    reason: error.to_string(),
                                });
                            }
                        }
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(50));
                        }
                        Err(error) => {
                            session_observer.on_event(ReceiverEvent::SessionError {
                                reason: error.to_string(),
                            });
                            thread::sleep(Duration::from_millis(200));
                        }
                    }
                }
            });

            let result = discovery::run(
                self.config.local_ip,
                self.config.phone_ip,
                &mut packets.replies,
                &control.shutdown,
                self.observer.as_ref(),
            );
            control.shutdown.store(true, Ordering::Release);
            result
        })
    }
}
