use std::{
    collections::VecDeque,
    fmt,
    sync::{Arc, Mutex},
};

use arc_swap::ArcSwap;

/// An immutable published value and its process-local revision number.
#[derive(Debug)]
pub struct Revision<T> {
    pub revision: u64,
    pub value: Arc<T>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevisionError {
    Conflict { expected: u64, actual: u64 },
    NotRetained { revision: u64 },
    Exhausted,
}

impl fmt::Display for RevisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict { expected, actual } => {
                write!(
                    f,
                    "expected revision {expected}, active revision is {actual}"
                )
            }
            Self::NotRetained { revision } => {
                write!(f, "revision {revision} is no longer retained")
            }
            Self::Exhausted => write!(f, "revision numbers are exhausted"),
        }
    }
}

impl std::error::Error for RevisionError {}

/// Serializes publication and keeps reads independent of the writer lock.
pub struct RevisionManager<T> {
    active: ArcSwap<Revision<T>>,
    history: Mutex<VecDeque<Arc<Revision<T>>>>,
    retained_history: usize,
}

impl<T> RevisionManager<T> {
    /// Publish the initial value as revision 1.
    ///
    /// `retained_history` is the number of previous revisions available for rollback.
    pub fn new(initial: T, retained_history: usize) -> Self {
        Self {
            active: ArcSwap::from_pointee(Revision {
                revision: 1,
                value: Arc::new(initial),
            }),
            history: Mutex::new(VecDeque::new()),
            retained_history,
        }
    }

    /// Capture a revision for use throughout an operation.
    pub fn current(&self) -> Arc<Revision<T>> {
        self.active.load_full()
    }

    /// Publish a prevalidated candidate if the expected revision is still active.
    pub fn publish(
        &self,
        expected_revision: u64,
        candidate: T,
    ) -> Result<Arc<Revision<T>>, RevisionError> {
        self.update(expected_revision, |_| Ok(Arc::new(candidate)))
    }

    /// Publish a retained value under a new revision number.
    pub fn rollback(
        &self,
        expected_revision: u64,
        target_revision: u64,
    ) -> Result<Arc<Revision<T>>, RevisionError> {
        self.update(expected_revision, |history| {
            history
                .iter()
                .find(|previous| previous.revision == target_revision)
                .map(|previous| Arc::clone(&previous.value))
                .ok_or(RevisionError::NotRetained {
                    revision: target_revision,
                })
        })
    }

    fn update(
        &self,
        expected_revision: u64,
        next_value: impl FnOnce(&VecDeque<Arc<Revision<T>>>) -> Result<Arc<T>, RevisionError>,
    ) -> Result<Arc<Revision<T>>, RevisionError> {
        let mut history = self
            .history
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let previous = self.current();
        if previous.revision != expected_revision {
            return Err(RevisionError::Conflict {
                expected: expected_revision,
                actual: previous.revision,
            });
        }
        let revision = expected_revision
            .checked_add(1)
            .ok_or(RevisionError::Exhausted)?;
        let updated = Arc::new(Revision {
            revision,
            value: next_value(&history)?,
        });

        history.push_back(previous);
        let evicted = if history.len() > self.retained_history {
            history.pop_front()
        } else {
            None
        };
        self.active.store(Arc::clone(&updated));
        // Reclaim an evicted user value after releasing the writer lock.
        drop(history);
        drop(evicted);
        Ok(updated)
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Barrier, thread};

    use super::*;

    #[test]
    fn a_pinned_revision_survives_publication_and_eviction() {
        let manager = RevisionManager::new("initial", 0);
        let pinned = manager.current();
        let updated = manager.publish(1, "next").unwrap();
        assert_eq!(updated.revision, 2);
        assert_eq!(*manager.current().value, "next");
        assert_eq!(pinned.revision, 1);
        assert_eq!(*pinned.value, "initial");
        assert_eq!(
            manager.rollback(2, 1).unwrap_err(),
            RevisionError::NotRetained { revision: 1 }
        );
    }

    #[test]
    fn competing_writers_using_one_base_have_one_winner() {
        let manager = RevisionManager::new("initial", 2);
        let start = Barrier::new(2);
        let results = thread::scope(|scope| {
            ["one", "two"]
                .map(|candidate| {
                    let manager = &manager;
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        manager.publish(1, candidate)
                    })
                })
                .map(|writer| writer.join().unwrap())
        });
        let conflict = RevisionError::Conflict {
            expected: 1,
            actual: 2,
        };
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| result.as_ref().err() == Some(&conflict))
                .count(),
            1
        );
        assert_eq!(manager.current().revision, 2);
    }

    #[test]
    fn rollback_reuses_value_with_a_new_revision_and_obeys_retention() {
        let manager = RevisionManager::new(String::from("initial"), 2);
        let initial = manager.current();
        manager.publish(1, "second".into()).unwrap();
        manager.publish(2, "third".into()).unwrap();

        assert_eq!(
            manager.rollback(2, 1).unwrap_err(),
            RevisionError::Conflict {
                expected: 2,
                actual: 3
            }
        );
        let rolled_back = manager.rollback(3, 1).unwrap();
        assert_eq!(rolled_back.revision, 4);
        assert!(Arc::ptr_eq(&rolled_back.value, &initial.value));

        assert_eq!(
            manager.rollback(4, 1).unwrap_err(),
            RevisionError::NotRetained { revision: 1 }
        );
        assert_eq!(manager.current().revision, 4);
        assert_eq!(*manager.rollback(4, 3).unwrap().value, "third");
    }
}
