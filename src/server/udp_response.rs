//! Bounded HTTP/3 target UDP responses without cross-thread slab contention.

use crate::datagram::DatagramHeader;
use crate::net::target_udp::TargetRecvBatch;

pub(super) struct UdpResponse {
    pub(super) connection_index: u64,
    pub(super) stream_id: u64,
    pub(super) datagrams: std::io::Result<UdpDatagrams>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum UdpDatagrams {
    Single(Vec<u8>),
    Batch(Vec<Vec<u8>>),
}

impl UdpDatagrams {
    #[inline]
    pub(super) fn single(bytes: Vec<u8>) -> Self {
        Self::Single(bytes)
    }

    /// Encode all deliverable datagrams in `batch[..count]` using `header`.
    ///
    /// A single deliverable datagram avoids allocating the outer `Vec`.
    #[inline]
    pub(super) fn from_batch(
        batch: &TargetRecvBatch,
        count: usize,
        header: &DatagramHeader,
    ) -> Option<Self> {
        let mut iter = batch.datagrams(count);
        let first = header.encode(iter.next()?);
        let Some(second) = iter.next() else {
            return Some(Self::Single(first));
        };
        let mut packets = Vec::with_capacity(count.min(crate::net::target_udp::TARGET_BATCH_SIZE));
        packets.push(first);
        packets.push(header.encode(second));
        for payload in iter {
            packets.push(header.encode(payload));
        }
        Some(Self::Batch(packets))
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Batch(packets) => packets.len(),
        }
    }

    #[inline]
    pub(super) fn into_packets(self) -> UdpDatagramsIter {
        match self {
            Self::Single(packet) => UdpDatagramsIter::Single(Some(packet)),
            Self::Batch(packets) => UdpDatagramsIter::Batch(packets.into_iter()),
        }
    }
}

pub(super) enum UdpDatagramsIter {
    Single(Option<Vec<u8>>),
    Batch(std::vec::IntoIter<Vec<u8>>),
}

impl Iterator for UdpDatagramsIter {
    type Item = Vec<u8>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Single(packet) => packet.take(),
            Self::Batch(packets) => packets.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_or_oversized_batch_returns_none() {
        let mut batch = TargetRecvBatch::new(3);
        let header = DatagramHeader::new(4).unwrap();
        assert_eq!(UdpDatagrams::from_batch(&batch, 0, &header), None);

        batch.first_mut().copy_from_slice(b"abcd");
        batch.set_single(4);
        assert_eq!(UdpDatagrams::from_batch(&batch, 1, &header), None);
    }

    #[test]
    fn single_deliverable_datagram_uses_single_variant() {
        let mut batch = TargetRecvBatch::new(64);
        batch.first_mut()[..3].copy_from_slice(b"hey");
        batch.set_single(3);
        let header = DatagramHeader::new(12).unwrap();

        let datagrams = UdpDatagrams::from_batch(&batch, 1, &header).unwrap();
        assert_eq!(datagrams, UdpDatagrams::Single(header.encode(b"hey")));
        assert_eq!(datagrams.len(), 1);
        let packets: Vec<Vec<u8>> = datagrams.into_packets().collect();
        assert_eq!(packets, vec![header.encode(b"hey")]);
    }

    #[test]
    fn multi_packet_batch_preserves_order() {
        let datagrams = UdpDatagrams::Batch(vec![vec![1, 2], vec![3, 4, 5]]);
        assert_eq!(datagrams.len(), 2);
        let packets: Vec<Vec<u8>> = datagrams.into_packets().collect();
        assert_eq!(packets, vec![vec![1, 2], vec![3, 4, 5]]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_recv_mmsg_batch_frames_all_deliverable_packets() {
        use std::net::UdpSocket;
        use std::os::fd::AsRawFd;

        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        let source = UdpSocket::bind("127.0.0.1:0").unwrap();
        source.connect(target.local_addr().unwrap()).unwrap();
        source.send(b"one").unwrap();
        source.send(b"toolong").unwrap();
        source.send(b"two").unwrap();

        let mut batch = TargetRecvBatch::new(3);
        let count = crate::net::target_udp::recv_mmsg(target.as_raw_fd(), &mut batch).unwrap();
        assert_eq!(count, 3);

        let header = DatagramHeader::new(4).unwrap();
        let datagrams = UdpDatagrams::from_batch(&batch, count, &header).unwrap();
        assert_eq!(datagrams.len(), 2);
        let packets: Vec<Vec<u8>> = datagrams.into_packets().collect();
        assert_eq!(packets, vec![header.encode(b"one"), header.encode(b"two")]);
    }
}
