
use std::{
    cell::UnsafeCell,
    mem::MaybeUninit,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

#[repr(align(128))]
struct Padded(AtomicUsize);

struct Ring<T> {
    slots: Box<[UnsafeCell<MaybeUninit<T>>]>,
    mask: usize,
    head: Padded,
    tail: Padded,
}

// SAFETY: the producer writes only slots outside `head..tail` and the consumer reads only
// slots inside it; each publishes with a release store the other loads with acquire before
// touching a slot. Items cross threads, hence `T: Send`.
unsafe impl<T: Send> Sync for Ring<T> {}

impl<T> Drop for Ring<T> {
    fn drop(&mut self) {
        let (head, tail) = (*self.head.0.get_mut(), *self.tail.0.get_mut());
        let mut at = head;
        while at != tail {
            // SAFETY: every slot in `head..tail` was written and not read.
            unsafe { (*self.slots[at & self.mask].get()).assume_init_drop() };
            at = at.wrapping_add(1);
        }
    }
}

pub(crate) struct Producer<T> {
    ring: Arc<Ring<T>>,
    tail: usize,
    head_seen: usize,
}

pub(crate) struct Consumer<T> {
    ring: Arc<Ring<T>>,
    head: usize,
    tail_seen: usize,
}

pub(crate) fn ring<T>(capacity: usize) -> (Producer<T>, Consumer<T>) {
    let len = capacity.max(1).next_power_of_two();
    let ring = Arc::new(Ring {
        slots: (0..len)
            .map(|_| UnsafeCell::new(MaybeUninit::uninit()))
            .collect(),
        mask: len - 1,
        head: Padded(AtomicUsize::new(0)),
        tail: Padded(AtomicUsize::new(0)),
    });
    (
        Producer {
            ring: Arc::clone(&ring),
            tail: 0,
            head_seen: 0,
        },
        Consumer {
            ring,
            head: 0,
            tail_seen: 0,
        },
    )
}

impl<T> Producer<T> {
    #[inline(always)]
    pub(crate) fn push(&mut self, item: T) -> Result<(), T> {
        let len = self.ring.slots.len();
        if self.tail.wrapping_sub(self.head_seen) == len {
            self.head_seen = self.ring.head.0.load(Ordering::Acquire);
            if self.tail.wrapping_sub(self.head_seen) == len {
                return Err(item);
            }
        }
        // SAFETY: the slot is outside `head..tail`, which the consumer never reads.
        unsafe { (*self.ring.slots[self.tail & self.ring.mask].get()).write(item) };
        self.tail = self.tail.wrapping_add(1);
        self.ring.tail.0.store(self.tail, Ordering::Release);
        Ok(())
    }
}

impl<T> Consumer<T> {
    pub(crate) fn pop(&mut self) -> Option<T> {
        if self.head == self.tail_seen {
            self.tail_seen = self.ring.tail.0.load(Ordering::Acquire);
            if self.head == self.tail_seen {
                return None;
            }
        }
        // SAFETY: the slot is inside `head..tail`, written by the producer before it published
        // `tail`, and read once: `head` moves past it right after.
        let item =
            unsafe { (*self.ring.slots[self.head & self.ring.mask].get()).assume_init_read() };
        self.head = self.head.wrapping_add(1);
        self.ring.head.0.store(self.head, Ordering::Release);
        Some(item)
    }

    pub(crate) fn is_abandoned(&self) -> bool {
        let gone = Arc::strong_count(&self.ring) == 1;
        if gone {
            std::sync::atomic::fence(Ordering::Acquire);
        }
        gone
    }
}
