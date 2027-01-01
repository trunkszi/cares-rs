//! External consumer crate verifying `#[derive(DnsRecordExtract)]` and `cares_query_table!`
//! macro hygiene when standard library names and `cares` itself are shadowed in local scope.

#[allow(dead_code, non_camel_case_types)]
pub mod shadowed {
    pub type Result<T> = ::core::marker::PhantomData<T>;

    pub enum Option {
        None,
    }

    pub struct String;

    pub struct Vec<T>(::core::marker::PhantomData<T>);

    pub mod cares {}

    #[derive(
        ::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq, ::cares::DnsRecordExtract,
    )]
    #[dns(rr_type = "A", section = "Answer")]
    pub struct ShadowedHostA {
        pub address: ::core::net::Ipv4Addr,
        pub owner: ::std::string::String,
        pub ttl: u32,
        pub dns_class: ::cares::types::DnsClass,
    }

    #[derive(
        ::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq, ::cares::DnsRecordExtract,
    )]
    #[dns(rr_type = "AAAA", section = "Answer")]
    pub struct ShadowedHostAaaa {
        pub address: ::core::net::Ipv6Addr,
    }

    ::cares::cares_query_table! {
        pub enum ShadowedQueries {
            web_a { name: "hygiene.example.test", rr_type: A, class: IN },
            web_aaaa { name: "hygiene.example.test", rr_type: AAAA, class: IN },
            txt_info { name: "txt.hygiene.example.test", rr_type: TXT, class: IN },
        }
    }

    /// Exercises both derived extraction traits and zero-allocation query table round-trips.
    pub fn verify_hygiene() -> ::cares::Result<()> {
        let host = ShadowedHostA {
            address: ::core::net::Ipv4Addr::new(192, 0, 2, 44),
            owner: ::std::string::String::from("hygiene.example.test"),
            ttl: 60,
            dns_class: ::cares::types::DnsClass::IN,
        };
        let record = ::cares::record::IntoDnsRecord::into_dns_record(host)?;
        let decoded: ShadowedHostA =
            ::cares::record::FromDnsRecord::from_dns_record(record.as_ref())?;
        assert_eq!(decoded.address, ::core::net::Ipv4Addr::new(192, 0, 2, 44));
        assert_eq!(decoded.owner, "hygiene.example.test");
        assert_eq!(ShadowedHostA::RR_TYPE_CODE, 1);

        let v6 = ShadowedHostAaaa {
            address: ::core::net::Ipv6Addr::LOCALHOST,
        };
        let v6_rec = ::cares::record::IntoDnsRecord::into_dns_record(v6)?;
        let v6_dec: ShadowedHostAaaa =
            ::cares::record::FromDnsRecord::from_dns_record(v6_rec.as_ref())?;
        assert_eq!(v6_dec.address, ::core::net::Ipv6Addr::LOCALHOST);

        let mut packet = [0u8; 64];
        let written = match ShadowedQueries::WebA.encode(0x1234, &mut packet) {
            ::core::result::Result::Ok(n) => n,
            ::core::result::Result::Err(msg) => {
                return ::core::result::Result::Err(::cares::AresError::invalid_record(msg));
            }
        };
        let route = match ShadowedQueries::decode(&packet[..written]) {
            ::core::result::Result::Ok(r) => r,
            ::core::result::Result::Err(msg) => {
                return ::core::result::Result::Err(::cares::AresError::invalid_record(msg));
            }
        };
        assert_eq!(route, ShadowedQueries::WebA);
        let _shadow_res: Result<()> = ::core::marker::PhantomData;
        let _shadow_opt = Option::None;
        let _shadow_str = String;
        let _shadow_vec: Vec<u8> = Vec(::core::marker::PhantomData);
        ::core::result::Result::Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn shadowed_consumer_macros_work() {
        assert!(crate::shadowed::verify_hygiene().is_ok());
    }
}
