use std::time::Duration;
use tokio::{
    sync::{Mutex, Semaphore, SemaphorePermit, watch},
    time::{Instant, sleep_until},
};

pub struct Rate {
    next: Mutex<Instant>,
    spacing: Duration,
    in_flight: Semaphore,
}

impl Rate {
    pub fn new(per_second: u32, concurrency: usize) -> Self {
        let per_second = per_second.max(1);
        Self {
            next: Mutex::new(Instant::now()),
            spacing: Duration::from_secs_f64(1.0 / f64::from(per_second)),
            in_flight: Semaphore::new(concurrency.max(1)),
        }
    }

    pub async fn wait(&self) -> SemaphorePermit<'_> {
        let target = {
            let mut next = self.next.lock().await;
            let now = Instant::now();
            let slot = (*next).max(now);
            *next = slot + self.spacing;
            slot
        };
        if target > Instant::now() {
            sleep_until(target).await;
        }
        self.in_flight
            .acquire()
            .await
            .expect("request limiter remains open")
    }
}

pub async fn cancelled(receiver: &mut watch::Receiver<bool>) {
    let _ = receiver.wait_for(|cancelled| *cancelled).await;
}
