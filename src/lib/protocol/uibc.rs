use aes::cipher::{KeyIvInit, StreamCipher};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Back,
    Home,
}

pub struct Uibc(TcpStream);

impl Uibc {
    pub fn connect(phone: Ipv4Addr, port: u16) -> io::Result<Self> {
        let socket = TcpStream::connect_timeout(
            &SocketAddrV4::new(phone, port).into(),
            Duration::from_secs(4),
        )?;
        socket.set_nodelay(true)?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        Ok(Self(socket))
    }

    pub fn send(&mut self, key: Key, session_key: &[u8; 16]) -> io::Result<()> {
        let mut packet = [0; 34];
        packet[..4].copy_from_slice(&[0, 3, 0, 34]);
        let (iv, body) = packet[4..].split_first_chunk_mut::<16>().unwrap();
        getrandom::fill(iv).map_err(io::Error::other)?;
        body[..6].fill(0xff);
        body[6] = match key {
            Key::Back => 2,
            Key::Home => 3,
        };
        body[8] = 5;
        ctr::Ctr128BE::<aes::Aes128>::new(session_key.into(), (&*iv).into()).apply_keystream(body);
        self.0.write_all(&packet)
    }
}
