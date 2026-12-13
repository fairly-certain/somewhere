//! FFmpeg inserts an access unit delimiter for each picture. Assemble all
//! slices of a picture before publishing it, including on multi-slice x264.
use crate::protocol::{Frame, MAX_FRAME, invalid};
use std::io::{self, Read};

#[derive(Default)]
struct Picture {
    config: Vec<u8>,
    data: Vec<u8>,
    kind: u8,
    pts: u64,
}

impl Picture {
    fn flush(&mut self, send: &mut impl FnMut(Frame)) {
        if self.kind == 0 {
            return;
        }
        if !self.config.is_empty() {
            send(Frame {
                kind: 1,
                pts: self.pts,
                data: std::mem::take(&mut self.config).into(),
            });
        }
        send(Frame {
            kind: self.kind,
            pts: self.pts,
            data: std::mem::take(&mut self.data).into(),
        });
        self.pts += 33_333;
        self.kind = 0;
    }

    fn nal(&mut self, codec: u8, nal: &[u8], send: &mut impl FnMut(Frame)) -> io::Result<()> {
        let Some(&first) = nal.first() else {
            return Ok(());
        };
        let (delimiter, config, key, slice) = if codec == 2 {
            let typ = (first >> 1) & 63;
            (
                typ == 35,
                matches!(typ, 32..=34),
                matches!(typ, 16..=21),
                typ < 32,
            )
        } else {
            let typ = first & 31;
            (
                typ == 9,
                matches!(typ, 7 | 8),
                typ == 5,
                matches!(typ, 1..=5),
            )
        };
        if delimiter || config {
            self.flush(send);
        }
        if delimiter {
            return Ok(());
        }
        if slice {
            self.kind = if key { 2 } else { 3 };
        }
        let dest = if config {
            &mut self.config
        } else {
            &mut self.data
        };
        if dest.len() + 4 + nal.len() > MAX_FRAME {
            return Err(invalid());
        }
        dest.extend_from_slice(&[0, 0, 0, 1]);
        dest.extend_from_slice(nal);
        Ok(())
    }
}

pub(crate) fn stream(
    mut pipe: impl Read,
    codec: u8,
    mut send: impl FnMut(Frame),
) -> io::Result<()> {
    let mut buf = [0; 32768];
    let mut nal = Vec::new();
    let mut zeros = 0;
    let mut picture = Picture::default();
    loop {
        let n = pipe.read(&mut buf)?;
        if n == 0 {
            picture.nal(codec, &nal, &mut send)?;
            picture.flush(&mut send);
            return Ok(());
        }
        for &b in &buf[..n] {
            if b == 1 && zeros >= 2 {
                nal.truncate(nal.len() - zeros);
                picture.nal(codec, &nal, &mut send)?;
                nal.clear();
            } else {
                if nal.len() == MAX_FRAME {
                    return Err(invalid());
                }
                nal.push(b);
            }
            zeros = if b == 0 { zeros + 1 } else { 0 };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn splits_both_codecs_including_multi_slice_pictures() {
        for (codec, types) in [(1, [9, 7, 8, 5, 5, 9, 1]), (2, [70, 64, 66, 38, 38, 70, 2])] {
            let bytes: Vec<_> = types.into_iter().flat_map(|t| [0, 0, 1, t, 1]).collect();
            let mut frames = vec![];
            stream(bytes.as_slice(), codec, |f| {
                frames.push((f.kind, f.data.len(), f.pts))
            })
            .unwrap();
            assert_eq!(frames, [(1, 12, 0), (2, 12, 0), (3, 6, 33333)]);
        }
    }
}
