//! Edge node service (scaffold). Sensor ingestion, Kalman tracking and islanding
//! are built in Feature 2 (Edge Sensing & Islanding).

fn main() {
    println!("nexus-edge scaffold — schemas available:");
    for (id, _) in nexus_schemas::ALL {
        println!("  {id}");
    }
    println!("max grant: {} s", nexus_security::MAX_GRANT_SECONDS);
}
