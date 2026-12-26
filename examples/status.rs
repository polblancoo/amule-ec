//! `cargo run --example status -- 127.0.0.1:4712 password`: what the daemon is doing.

fn main() -> Result<(), amule_ec::Error> {
    let mut args = std::env::args().skip(1);
    let (addr, password) = (args.next().unwrap_or("127.0.0.1:4712".into()), args.next().unwrap_or_default());
    let mut amule = amule_ec::Client::connect(addr.as_str(), &password)?;
    println!("aMule {}", amule.server_version.clone().unwrap_or_default());
    println!("{:#?}", amule.status()?);
    for d in amule.downloads()? {
        println!("{:>5.1}%  {:?}  {}", d.progress() * 100.0, d.status, d.name);
    }
    println!("{:?}", amule.directories()?);
    Ok(())
}
