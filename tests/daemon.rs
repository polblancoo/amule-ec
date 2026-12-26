//! Against a real `amuled`. Start one with its EC port on (see the README), then:
//!
//! `AMULE_EC_ADDR=127.0.0.1:4712 AMULE_EC_PASSWORD=test cargo test -- --ignored --nocapture`

use amule_ec::{Client, DownloadStatus, SearchQuery};

fn daemon() -> Client {
    let addr = std::env::var("AMULE_EC_ADDR").unwrap_or("127.0.0.1:4712".into());
    let password = std::env::var("AMULE_EC_PASSWORD").unwrap_or_default();
    Client::connect(addr.as_str(), &password).expect("a daemon with its EC port on")
}

const LINK: &str = "ed2k://|file|amule-ec-test.bin|1048576|0123456789ABCDEF0123456789ABCDEF|/";

#[test]
#[ignore]
fn a_wrong_password_is_refused() {
    let addr = std::env::var("AMULE_EC_ADDR").unwrap_or("127.0.0.1:4712".into());
    let wrong = Client::connect(addr.as_str(), "definitely not the password");
    assert!(matches!(wrong, Err(amule_ec::Error::Auth(_))), "{:?}", wrong.err());
}

#[test]
#[ignore]
fn a_download_is_added_paused_resumed_and_cancelled() {
    let mut amule = daemon();
    assert!(amule.server_version.is_some());
    let _ = amule.status().expect("status");

    println!("{}", amule.add_link(LINK).expect("add"));
    let queue = amule.downloads().expect("queue");
    let file = queue.iter().find(|d| d.name == "amule-ec-test.bin").expect("the link is in the queue");
    assert_eq!(file.size, 1_048_576);
    let hash = file.hash.expect("a hash");
    assert_eq!(amule_ec::ed2k_hash_hex(&hash), "0123456789ABCDEF0123456789ABCDEF");

    amule.pause(&hash).expect("pause");
    let paused = amule.downloads().unwrap().into_iter().find(|d| d.hash == Some(hash)).unwrap();
    assert!(paused.paused, "{paused:?}");
    assert_eq!(paused.status, DownloadStatus::Paused);

    amule.resume(&hash).expect("resume");
    let resumed = amule.downloads().unwrap().into_iter().find(|d| d.hash == Some(hash)).unwrap();
    assert!(!resumed.paused, "{resumed:?}");

    amule.cancel(&hash).expect("cancel");
    assert!(amule.downloads().unwrap().iter().all(|d| d.hash != Some(hash)), "gone from the queue");
}

#[test]
#[ignore]
fn the_folders_are_read_and_changed_and_put_back() {
    let mut amule = daemon();
    let before = amule.directories().expect("folders");
    assert!(!before.incoming.is_empty() && !before.temp.is_empty(), "{before:?}");
    let changed = amule_ec::Directories { incoming: format!("{}-b", before.incoming), temp: format!("{}-b", before.temp) };
    amule.set_directories(&changed).expect("set");
    assert_eq!(amule.directories().unwrap(), changed);
    amule.set_directories(&before).expect("put back");
    assert_eq!(amule.directories().unwrap(), before);
}

#[test]
#[ignore]
fn a_search_can_start_and_stop_even_with_no_network() {
    let mut amule = daemon();
    // Without a connection the daemon refuses or finds nothing; either way the client must not break.
    match amule.search(&SearchQuery::new("ubuntu")) {
        Ok(said) => {
            println!("search: {said}");
            let _ = amule.search_progress().expect("progress");
            let _ = amule.search_results().expect("results");
            amule.stop_search().expect("stop");
        }
        Err(amule_ec::Error::Refused(why)) => println!("refused: {why}"),
        Err(other) => panic!("{other}"),
    }
}

#[test]
#[ignore = "needs a daemon: AMULE_EC_ADDR and AMULE_EC_PASSWORD"]
fn servers_are_added_listed_and_removed() {
    let mut client = daemon();
    // A run that stopped half way leaves it behind: the daemon refuses an address it has.
    for old in client.servers().unwrap().into_iter().filter(|s| s.address() == "185.3.4.5:4661") {
        client.remove_server(&old).unwrap();
    }
    client.add_server("185.3.4.5:4661", "amule-ec test").expect("add");
    let list = client.servers().expect("list");
    let ours = list.iter().find(|s| s.address() == "185.3.4.5:4661").expect("it is in the list, with the address it was given");
    assert_eq!(ours.name, "amule-ec test");
    client.remove_server(ours).expect("remove");
    assert!(!client.servers().unwrap().iter().any(|s| s.address() == "185.3.4.5:4661"));
}
