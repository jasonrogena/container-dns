use super::*;
use std::sync::{Arc, Barrier, Mutex};

const TEST_TIMEOUT: Duration = Duration::from_millis(500);

// setns() needs CAP_SYS_ADMIN, even when re-entering the caller's own namespace.
fn is_root() -> bool {
    // SAFETY: geteuid() has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

macro_rules! require_root {
    () => {
        if !is_root() {
            eprintln!("Skipping: test needs root to call setns()");
            return;
        }
    };
}

fn own_pid() -> i32 {
    std::process::id() as i32
}

#[test]
fn returns_closure_result_from_child() {
    require_root!();
    let expected = gethostname().unwrap().to_string_lossy().to_string();
    let result: Result<String, ChildProcessError> = run_in_namespace_with_timeout(
        own_pid(),
        namespaces::Type::Uts,
        (),
        |_| Ok(gethostname().unwrap().to_string_lossy().to_string()),
        TEST_TIMEOUT,
    );
    assert_eq!(result.unwrap(), expected);
}

#[test]
fn returns_closure_error_from_child() {
    require_root!();
    let result: Result<u32, ChildProcessError> = run_in_namespace_with_timeout(
        own_pid(),
        namespaces::Type::Net,
        (),
        |_| Err(ChildProcessError::Generic("boom".to_string())),
        TEST_TIMEOUT,
    );
    assert!(matches!(result, Err(ChildProcessError::Generic(m)) if m == "boom"));
}

#[test]
fn works_in_mount_namespace() {
    require_root!();
    let result: Result<bool, ChildProcessError> = run_in_namespace_with_timeout(
        own_pid(),
        namespaces::Type::Mount,
        (),
        |_| Ok(std::path::Path::new("/proc/loadavg").exists()),
        TEST_TIMEOUT,
    );
    assert!(result.unwrap());
}

#[test]
fn reports_setns_failure() {
    require_root!();
    let result: Result<u32, ChildProcessError> = run_in_namespace_with_timeout(
        i32::MAX, // No such process, so its namespace file can't be opened
        namespaces::Type::Uts,
        (),
        |_| Ok(1),
        TEST_TIMEOUT,
    );
    assert!(matches!(result, Err(ChildProcessError::Generic(_))));
}

#[test]
fn child_panic_is_contained() {
    require_root!();
    let result: Result<u32, ChildProcessError> = run_in_namespace_with_timeout(
        own_pid(),
        namespaces::Type::Uts,
        (),
        |_| panic!("child panicked"),
        TEST_TIMEOUT,
    );
    assert!(matches!(result, Err(ChildProcessError::ChildThreadPanic())));
}

#[test]
fn hung_child_times_out_and_is_killed() {
    require_root!();
    let started = Instant::now();
    let result: Result<u32, ChildProcessError> = run_in_namespace_with_timeout(
        own_pid(),
        namespaces::Type::Uts,
        (),
        |_| {
            std::thread::sleep(Duration::from_secs(60));
            Ok(1)
        },
        TEST_TIMEOUT,
    );
    assert!(matches!(result, Err(ChildProcessError::Timeout(_))));
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// Reproduces the production hang: a lock held by another thread when fork() runs can
/// never be released in the child. Before the fix the parent waited for the child forever.
#[test]
fn child_deadlocked_on_inherited_lock_times_out() {
    require_root!();
    static SHARED: Mutex<()> = Mutex::new(());

    let started = Instant::now();
    let barrier = Arc::new(Barrier::new(2));
    let holder_barrier = barrier.clone();
    let holder = std::thread::spawn(move || {
        let _guard = SHARED.lock().unwrap();
        holder_barrier.wait();
        std::thread::sleep(Duration::from_secs(2));
    });
    barrier.wait();

    let result: Result<u32, ChildProcessError> = run_in_namespace_with_timeout(
        own_pid(),
        namespaces::Type::Uts,
        (),
        |_| {
            let _guard = SHARED.lock().unwrap();
            Ok(1)
        },
        TEST_TIMEOUT,
    );
    let elapsed = started.elapsed();
    holder.join().unwrap();

    assert!(matches!(result, Err(ChildProcessError::Timeout(_))));
    assert!(elapsed < Duration::from_secs(2));
}

/// Logging from the child must not block when another thread held the stdout lock at
/// fork() time (in production, hickory logs every DNS query from other threads).
#[test]
fn child_logging_does_not_block_on_inherited_stdout_lock() {
    require_root!();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(io::stdout)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);

    let barrier = Arc::new(Barrier::new(2));
    let holder_barrier = barrier.clone();
    let holder = std::thread::spawn(move || {
        let _stdout = io::stdout().lock();
        holder_barrier.wait();
        std::thread::sleep(Duration::from_secs(1));
    });
    barrier.wait();

    let result: Result<u32, ChildProcessError> = run_in_namespace_with_timeout(
        own_pid(),
        namespaces::Type::Uts,
        (),
        |_| {
            tracing::info!("Logging from inside the namespace child");
            Ok(42)
        },
        TEST_TIMEOUT,
    );
    holder.join().unwrap();

    assert_eq!(result.unwrap(), 42);
}
