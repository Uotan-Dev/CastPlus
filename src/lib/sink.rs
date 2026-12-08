use crate::media_packet::AccessUnit;
use crate::transport_stream::TransportStream;
use std::env;
use std::ffi::OsString;
use std::io::{self, BufWriter, ErrorKind};
use std::process::{Child, ChildStdin, Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaTrack {
    Video,
    Audio,
}

pub trait MediaSink: Send {
    fn push(&mut self, track: MediaTrack, unit: &AccessUnit) -> io::Result<()>;

    fn is_closed(&mut self) -> io::Result<bool> {
        Ok(false)
    }
}

pub trait MediaSinkFactory: Send + Sync {
    fn open(&self, title: &str) -> io::Result<Box<dyn MediaSink>>;
}

impl<F, S> MediaSinkFactory for F
where
    F: Fn(&str) -> io::Result<S> + Send + Sync,
    S: MediaSink + 'static,
{
    fn open(&self, title: &str) -> io::Result<Box<dyn MediaSink>> {
        Ok(Box::new((self)(title)?))
    }
}

#[derive(Debug, Clone)]
pub struct FfplaySinkFactory {
    executable: OsString,
}

impl FfplaySinkFactory {
    pub fn from_env() -> Self {
        let executable =
            env::var_os("FFPLAY").unwrap_or_else(|| default_ffplay_executable().into());
        Self { executable }
    }

    pub fn new(executable: impl Into<OsString>) -> Self {
        Self {
            executable: executable.into(),
        }
    }
}

impl Default for FfplaySinkFactory {
    fn default() -> Self {
        Self::from_env()
    }
}

impl MediaSinkFactory for FfplaySinkFactory {
    fn open(&self, title: &str) -> io::Result<Box<dyn MediaSink>> {
        Ok(Box::new(FfplaySink::spawn(&self.executable, title)?))
    }
}

pub struct FfplaySink {
    player: Child,
    mux: Option<TransportStream<BufWriter<ChildStdin>>>,
    closed: bool,
}

impl FfplaySink {
    pub fn spawn(executable: &std::ffi::OsStr, title: &str) -> io::Result<Self> {
        let mut player = Command::new(executable)
            .args([
                "-hide_banner",
                "-loglevel",
                "warning",
                "-fflags",
                "nobuffer",
                "-flags",
                "low_delay",
                "-fast",
                "-framedrop",
                "-infbuf",
                "-sync",
                "ext",
                "-thread_type",
                "slice",
                "-threads:v",
                "2",
                "-autoexit",
                "-window_title",
                title,
                "-f",
                "mpegts",
                "-fpsprobesize",
                "0",
                "-probesize",
                "32768",
                "-analyzeduration",
                "150000",
                "-i",
                "pipe:0",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|error| {
                if error.kind() == ErrorKind::NotFound {
                    io::Error::new(
                        ErrorKind::NotFound,
                        format!(
                            "{} not found; install FFmpeg or set FFPLAY",
                            executable.to_string_lossy()
                        ),
                    )
                } else {
                    error
                }
            })?;
        let writer = player.stdin.take().unwrap();
        let mux = TransportStream::new(BufWriter::with_capacity(64 * 1024, writer));
        Ok(Self {
            player,
            mux: Some(mux),
            closed: false,
        })
    }
}

impl MediaSink for FfplaySink {
    fn push(&mut self, track: MediaTrack, unit: &AccessUnit) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        let Some(mux) = self.mux.as_mut() else {
            self.closed = true;
            return Ok(());
        };
        let audio = matches!(track, MediaTrack::Audio);
        match mux.write_unit(audio, unit.pts, unit.keyframe, &unit.data) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::BrokenPipe => {
                self.mux = None;
                self.closed = true;
                if self.player.wait()?.success() {
                    Ok(())
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }

    fn is_closed(&mut self) -> io::Result<bool> {
        if self.closed {
            return Ok(true);
        }
        if self.player.try_wait()?.is_some() {
            self.closed = true;
            return Ok(true);
        }
        Ok(false)
    }
}

impl Drop for FfplaySink {
    fn drop(&mut self) {
        self.mux = None;
        let _ = self.player.kill();
        let _ = self.player.wait();
    }
}

fn default_ffplay_executable() -> &'static str {
    if cfg!(target_os = "windows") {
        "ffplay.exe"
    } else {
        "ffplay"
    }
}
