//! Start without a Secret Service to also exercise initial connection failure.
use keyring_core::{Error, api::CredentialStoreApi};
use zbus_secret_service_keyring_store::Store;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let user = std::process::id().to_string();
    let open = || Store::new()?.build("session-recovery-example", &user, None);
    let entry = match open() {
        Ok(entry) => entry,
        Err(e) => {
            println!("{e}\nStart Secret Service and press Enter.");
            std::io::stdin().read_line(&mut String::new())?;
            open()?
        }
    };
    assert!(matches!(entry.get_secret(), Err(Error::NoEntry)));
    entry.set_secret(b"test")?;
    entry.get_secret()?;

    println!("Restart Secret Service, unlock the same collection and press Enter.");
    std::io::stdin().read_line(&mut String::new())?;
    println!("Original store: {:?}", entry.get_secret().map(|_| ()));
    let fresh = open()?;
    println!("New store: {:?}", fresh.get_secret().map(|_| ()));
    fresh.delete_credential()?;
    Ok(())
}
