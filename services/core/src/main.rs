//! Command core service (scaffold). Correlation, health prediction and failover
//! are built in Feature 3 (Command Core & Failover).

fn main() {
    println!("nexus-core scaffold — schemas available:");
    for (id, _) in nexus_schemas::ALL {
        println!("  {id}");
    }
}
