use nexus_test_net::{free_port, free_port_pair, unique_name, wait_nats, NotUp};
use std::collections::HashSet;
use std::io::Write;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn ports_are_never_given_twice_even_across_threads() {
    let handles: Vec<_> = (0..8)
        .map(|_| std::thread::spawn(|| (0..250).map(|_| free_port()).collect::<Vec<_>>()))
        .collect();
    let all: Vec<u16> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    let set: HashSet<_> = all.iter().collect();
    assert_eq!(set.len(), all.len(), "a port was given twice");
}

#[test]
fn port_pairs_are_consecutive_and_unique() {
    let mut seen = HashSet::new();
    for _ in 0..100 {
        let (a, b) = free_port_pair();
        assert_eq!(b, a + 1);
        assert!(seen.insert(a) && seen.insert(b), "a port was given twice");
    }
    assert_ne!(unique_name("x"), unique_name("x"));
}

/// A fake server that sends one INFO line with `name`, to every connection.
fn fake_nats(name: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = writeln!(
                s,
                "INFO {{\"server_id\":\"X\",\"server_name\":\"{name}\",\"version\":\"2\"}}\r"
            );
        }
    });
    port
}

fn sleeper() -> std::process::Child {
    Command::new("sleep")
        .arg("30")
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn our_server_answering_is_up() {
    let port = fake_nats("mine");
    let mut child = sleeper();
    assert_eq!(
        wait_nats(&mut child, port, "mine", Duration::from_secs(5)),
        Ok(())
    );
    child.kill().unwrap();
}

#[test]
fn another_server_answering_is_not_up() {
    let port = fake_nats("someone-else");
    let mut child = sleeper();
    assert_eq!(
        wait_nats(&mut child, port, "mine", Duration::from_secs(5)),
        Err(NotUp::OtherServer("someone-else".into()))
    );
    child.kill().unwrap();
}

#[test]
fn an_exited_server_is_not_up_and_says_so() {
    let port = free_port(); // nothing listens
    let mut child = Command::new("false").spawn().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(matches!(
        wait_nats(&mut child, port, "mine", Duration::from_secs(5)),
        Err(NotUp::Exited(_))
    ));
}

#[test]
fn nothing_answering_times_out() {
    let port = free_port();
    let mut child = sleeper();
    assert_eq!(
        wait_nats(&mut child, port, "mine", Duration::from_millis(300)),
        Err(NotUp::Timeout)
    );
    child.kill().unwrap();
}

#[test]
fn a_real_nats_server_is_recognised_by_name() {
    let Ok(bin) = std::env::var("NATS_SERVER").or_else(|_| which("nats-server")) else {
        eprintln!("SKIP: nats-server not installed");
        return;
    };
    let port = free_port();
    let name = unique_name("t");
    let mut child = Command::new(bin)
        .args(["-a", "127.0.0.1", "-p", &port.to_string(), "-n", &name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let r = wait_nats(&mut child, port, &name, Duration::from_secs(10));
    child.kill().unwrap();
    assert_eq!(r, Ok(()));
}

fn which(cmd: &str) -> Result<String, std::env::VarError> {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .map(|d| format!("{d}/{cmd}"))
        .find(|p| std::path::Path::new(p).is_file())
        .ok_or(std::env::VarError::NotPresent)
}
