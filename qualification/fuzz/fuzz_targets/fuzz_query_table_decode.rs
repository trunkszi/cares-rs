#![no_main]

use libfuzzer_sys::fuzz_target;

cares::cares_query_table! {
    enum FuzzRoutes {
        host_a { name: "a.example.test", rr_type: A, class: IN },
        host_aaaa { name: "v6.example.test", rr_type: AAAA, class: IN },
        host_txt { name: "txt.example.test", rr_type: TXT, class: IN },
        host_srv { name: "svc.example.test", rr_type: SRV, class: IN },
        host_https { name: "https.example.test", rr_type: HTTPS, class: IN },
        host_caa { name: "caa.example.test", rr_type: CAA, class: IN },
        host_tlsa { name: "_443._tcp.tlsa.example.test", rr_type: TLSA, class: IN },
        chaos_bind { name: "version.bind.", rr_type: TXT, class: CHAOS },
        root_ns { name: ".", rr_type: NS, class: IN },
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(route) = FuzzRoutes::decode(data) {
        let mut buf = [0u8; 512];
        let id = if data.len() >= 2 {
            u16::from_be_bytes([data[0], data[1]])
        } else {
            0
        };
        if let Ok(len) = route.encode(id, &mut buf) {
            let redecoded = FuzzRoutes::decode(&buf[..len]);
            assert_eq!(redecoded, Ok(route));
        }
        let _ = (
            route.slot_name(),
            route.qname(),
            route.rr_type(),
            route.dns_class(),
        );
    }
    let _ = FuzzRoutes::dispatch().len();
});
