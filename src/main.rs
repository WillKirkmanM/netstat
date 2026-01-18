use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
use sysinfo::{Pid, System};

// Helper function: Turns a list of PIDs into a string like "1023/firefox"
fn get_process_name(pids: &[u32], system: &System) -> String {
    if pids.is_empty() {
        return String::from("-");
    }

    let mut results = Vec::new();

    for &pid_num in pids {
        // Convert generic u32 to sysinfo::Pid
        let pid = Pid::from_u32(pid_num);
        
        if let Some(process) = system.process(pid) {
            results.push(format!("{}/{}", pid_num, process.name().to_string_lossy()));
        } else {
            // Fallback if process name is not found (often due to permissions)
            results.push(format!("{}", pid_num));
        }
    }

    results.join(", ")
}

fn main() {
    // 1. Initialise sysinfo to resolve PIDs to Process Names later.
    // We refresh the system process list once at the start.
    let mut system = System::new_all();
    system.refresh_all();

    // 2. Define what to look for: IPv4 and IPv6, TCP and UDP.
    let af_flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let proto_flags = ProtocolFlags::TCP | ProtocolFlags::UDP;

    // 3. Get the socket information using netstat2.
    // Returns a Result, so we unwrap or default to an empty list on failure.
    let sockets_info = get_sockets_info(af_flags, proto_flags).unwrap_or_default();

    // 4. Print the Header
    println!(
        "{:<5} {:<30} {:<30} {:<12} {:<20}",
        "Proto", "Local Address", "Remote Address", "State", "PID/Program"
    );

    // 5. Iterate through the sockets and print details
    for si in sockets_info {
        match si.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp_info) => {
                let local = format!("{}:{}", tcp_info.local_addr, tcp_info.local_port);
                let remote = format!("{}:{}", tcp_info.remote_addr, tcp_info.remote_port);
                let state = format!("{:?}", tcp_info.state);
                
                // Resolve the PID to a name
                let pid_str = get_process_name(&si.associated_pids, &system);

                println!(
                    "{:<5} {:<30} {:<30} {:<12} {:<20}",
                    "TCP", local, remote, state, pid_str
                );
            }
            ProtocolSocketInfo::Udp(udp_info) => {
                let local = format!("{}:{}", udp_info.local_addr, udp_info.local_port);
                // UDP is connectionless, so "Remote" and "State" are less relevant
                let remote = "*:*"; 
                let state = "NONE";
                
                let pid_str = get_process_name(&si.associated_pids, &system);

                println!(
                    "{:<5} {:<30} {:<30} {:<12} {:<20}",
                    "UDP", local, remote, state, pid_str
                );
            }
        }
    }
}