pub struct Post<'a> {
    pub non_confirmable: bool,
    pub path: &'a [u8],
    pub payload: &'a [u8],
}

fn extended(nibble: u8, bytes: &mut &[u8]) -> Option<usize> {
    match nibble {
        0..=12 => Some(nibble.into()),
        13 => {
            let (value, rest) = bytes.split_first()?;
            *bytes = rest;
            Some(13 + usize::from(*value))
        }
        14 => {
            let ([high, low], rest) = bytes.split_first_chunk::<2>()?;
            *bytes = rest;
            Some(269 + usize::from(u16::from_be_bytes([*high, *low])))
        }
        _ => None,
    }
}

pub fn parse_post(datagram: &[u8]) -> Option<Post<'_>> {
    let (header, rest) = datagram.split_first_chunk::<4>()?;
    let token_len = (header[0] & 15) as usize;
    let kind = (header[0] >> 4) & 3;
    if header[0] >> 6 != 1 || kind > 1 || token_len > 8 || header[1] != 2 {
        return None;
    }
    let mut bytes = rest.get(token_len..)?;
    let mut number = 0u16;
    let mut path = None;
    while let Some((&option, rest)) = bytes.split_first() {
        if option == 255 {
            return (!rest.is_empty()).then_some(Post {
                non_confirmable: kind == 1,
                path: path?,
                payload: rest,
            });
        }
        bytes = rest;
        let delta = u16::try_from(extended(option >> 4, &mut bytes)?).ok()?;
        number = number.checked_add(delta)?;
        let length = extended(option & 15, &mut bytes)?;
        let (value, rest) = bytes.split_at_checked(length)?;
        if number == 11 && path.replace(value).is_some() {
            return None;
        }
        bytes = rest;
    }
    None
}

// The caller appends the JSON body after the payload marker.
pub fn post(host: &str, path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(384);
    out.extend([0x40, 2, 0, 0]);
    for (delta, value) in [(3, host.as_bytes()), (8, path)] {
        if value.len() < 13 {
            out.push(delta << 4 | value.len() as u8);
        } else {
            out.extend([delta << 4 | 13, (value.len() - 13) as u8]);
        }
        out.extend_from_slice(value);
    }
    out.push(255);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Broadcast framing observed from a Huawei handset; payload reduced to omit identifiers.
    const DISCOVERY: &[u8] =
        b"\x50\x02\xD3\x19\x3D\x01\x31\x39\x32.168.31.255\x8D\x02device_discover\xFF{}\0";

    #[test]
    fn parses_handset_broadcast_and_rejects_truncated_options() {
        let request = parse_post(DISCOVERY).unwrap();
        assert!(request.non_confirmable);
        assert_eq!(request.path, b"device_discover");
        assert_eq!(request.payload, b"{}\0");
        let marker = DISCOVERY.iter().position(|b| *b == 255).unwrap();
        for end in 0..=marker + 1 {
            assert!(parse_post(&DISCOVERY[..end]).is_none(), "cut at {end}");
        }
    }

    #[test]
    fn does_not_route_nested_paths_or_reserved_option_lengths() {
        assert!(parse_post(b"\x50\x02\0\0\xB1a\x01b\xFF{}").is_none());
        assert!(parse_post(b"\x50\x02\0\0\xBF\xFF{}").is_none());
    }
}
