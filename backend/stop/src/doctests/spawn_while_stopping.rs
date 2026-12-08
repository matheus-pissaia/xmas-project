let mut stopping = stop::Tasks::new().stop();
stopping.spawn("late", |stop| async move { Ok(()) });
