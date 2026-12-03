
use {
    crate::umem::{
        CompletedFrameOffset, Frame, FrameOffset, MappedFrameMut, OwnedUmem, OwnedUmemFrame, Umem,
    },
    std::sync::Arc,
};

pub(crate) struct LoopFrames {
    umem: Arc<OwnedUmem>,
    own: Vec<usize>,
    lent_from: usize,
}

impl LoopFrames {
    pub(crate) fn split(umem: Arc<OwnedUmem>, own: usize) -> Self {
        let mut frames: Vec<_> = std::iter::from_fn(|| umem.reserve()).collect();
        frames.sort_unstable_by_key(|f| f.offset().0);
        let lent = frames.split_off(own.min(frames.len()));
        let lent_from = lent.first().map_or(usize::MAX, |f| f.offset().0);
        for frame in lent {
            umem.release(frame);
        }
        Self {
            umem,
            own: frames.iter().map(|f| f.offset().0).collect(),
            lent_from,
        }
    }

    pub(crate) fn frame_size(&self) -> usize {
        self.umem.frame_size()
    }

    #[inline]
    pub(crate) const fn available(&self) -> usize {
        self.own.len()
    }

    #[inline]
    pub(crate) fn reserve(&mut self) -> Option<OwnedUmemFrame> {
        Some(OwnedUmemFrame::from_offset(self.own.pop()?, 0))
    }

    #[inline]
    pub(crate) fn release(&mut self, frame: OwnedUmemFrame) {
        if frame.offset().0 < self.lent_from {
            self.own.push(frame.offset().0);
        } else {
            self.umem.release(frame);
        }
    }

    #[inline]
    pub(crate) fn release_completed(
        &mut self,
        CompletedFrameOffset(FrameOffset(at)): CompletedFrameOffset,
    ) {
        self.release(OwnedUmemFrame::from_offset(at, 0));
    }

    #[inline]
    pub(crate) fn map_frame_mut(
        &self,
        frame: OwnedUmemFrame,
    ) -> MappedFrameMut<'_, OwnedUmemFrame> {
        self.umem.map_frame_mut(frame)
    }
}
