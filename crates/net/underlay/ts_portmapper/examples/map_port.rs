//! Asks a router for a mapping, and again for each line of input. It ends the mapping with the input.
//!
//! Arguments: the router's address, our address in its network, and our port.

use std::{env, error::Error, io};

use ts_portmapper::PortMapper;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [router, own_ip, port] = args.as_slice() else {
        return Err("arguments: router, own address, port".into());
    };
    let mut mapper = PortMapper::new(router.parse()?, own_ip.parse()?, port.parse()?);
    let mut lines = io::stdin().lines();
    loop {
        match mapper.update().await {
            Ok(mapping) => println!("{:?} {}", mapping.protocol, mapping.external),
            Err(error) => println!("error: {error}"),
        }
        println!("{:?}", mapper.protocols());
        if lines.next().transpose()?.is_none() {
            break;
        }
    }
    mapper.release().await;
    println!("ended");
    Ok(())
}
