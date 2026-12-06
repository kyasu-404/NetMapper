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
        Self {
            next: Mutex::new(Instant::now()),
            spacing: Duration::from_secs_f64(1.0 / f64::from(per_second)),
            in_flight: Semaphore::new(concurrency),
        }
    }

    pub async fn wait(&self) -> SemaphorePermit<'_> {
        let permit = self
            .in_flight
            .acquire()
            .await
            .expect("request limiter remains open");
        let mut next = self.next.lock().await;
        if *next > Instant::now() {
            sleep_until(*next).await;
        }
        *next = Instant::now() + self.spacing;
        permit
    }
}

pub async fn cancelled(receiver: &mut watch::Receiver<bool>) {
    let _ = receiver.wait_for(|cancelled| *cancelled).await;
}
