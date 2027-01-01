use std::mem::{align_of, offset_of, size_of};

use cares_sys::*;

macro_rules! push_struct {
    ($out:ident, $ty:ident { $($field:ident),* $(,)? }) => {
        $out.push((concat!(stringify!($ty), ".size"), size_of::<$ty>()));
        $out.push((concat!(stringify!($ty), ".align"), align_of::<$ty>()));
        $(
            $out.push((
                concat!(stringify!($ty), ".", stringify!($field)),
                offset_of!($ty, $field),
            ));
        )*
    };
}

macro_rules! push_enum {
    ($out:ident, $ty:ident { $($val:ident),* $(,)? }) => {
        $out.push((concat!(stringify!($ty), ".size"), size_of::<$ty>()));
        $out.push((concat!(stringify!($ty), ".align"), align_of::<$ty>()));
        $(
            $out.push((stringify!($val), $val.0 as usize));
        )*
    };
}

#[cfg(cares_has_dnssec_rr_types)]
macro_rules! push_consts {
    ($out:ident, $($val:ident),* $(,)?) => {
        $(
            $out.push((stringify!($val), $val.0 as usize));
        )*
    };
}

pub fn expected() -> Vec<(&'static str, usize)> {
    let mut values = Vec::with_capacity(420);
    push_struct!(
        values,
        ares_socket_functions_ex {
            version,
            flags,
            asocket,
            aclose,
            asetsockopt,
            aconnect,
            arecvfrom,
            asendto,
            agetsockname,
            abind,
            aif_nametoindex,
            aif_indextoname,
        }
    );
    push_struct!(
        values,
        ares_server_failover_options {
            retry_chance,
            retry_delay
        }
    );
    push_struct!(
        values,
        ares_options {
            flags,
            timeout,
            tries,
            ndots,
            udp_port,
            tcp_port,
            socket_send_buffer_size,
            socket_receive_buffer_size,
            servers,
            nservers,
            domains,
            ndomains,
            lookups,
            sock_state_cb,
            sock_state_cb_data,
            sortlist,
            nsort,
            ednspsz,
            resolvconf_path,
            hosts_path,
            udp_max_queries,
            maxtimeout,
            qcache_max_ttl,
            evsys,
            server_failover_opts,
        }
    );
    push_struct!(values, ares_in6_addr { _S6_un });
    push_struct!(values, ares_addr { family, addr });
    push_struct!(values, ares_fd_events_t { fd, events });
    push_enum!(
        values,
        ares_status_t {
            ARES_SUCCESS,
            ARES_ENODATA,
            ARES_EFORMERR,
            ARES_ESERVFAIL,
            ARES_ENOTFOUND,
            ARES_ENOTIMP,
            ARES_EREFUSED,
            ARES_EBADQUERY,
            ARES_EBADNAME,
            ARES_EBADFAMILY,
            ARES_EBADRESP,
            ARES_ECONNREFUSED,
            ARES_ETIMEOUT,
            ARES_EOF,
            ARES_EFILE,
            ARES_ENOMEM,
            ARES_EDESTRUCTION,
            ARES_EBADSTR,
            ARES_EBADFLAGS,
            ARES_ENONAME,
            ARES_EBADHINTS,
            ARES_ENOTINITIALIZED,
            ARES_ELOADIPHLPAPI,
            ARES_EADDRGETNETWORKPARAMS,
            ARES_ECANCELLED,
            ARES_ESERVICE,
            ARES_ENOSERVER,
        }
    );
    push_enum!(
        values,
        ares_bool_t {
            ARES_FALSE,
            ARES_TRUE
        }
    );
    push_enum!(
        values,
        ares_evsys_t {
            ARES_EVSYS_DEFAULT,
            ARES_EVSYS_WIN32,
            ARES_EVSYS_EPOLL,
            ARES_EVSYS_KQUEUE,
            ARES_EVSYS_POLL,
            ARES_EVSYS_SELECT,
        }
    );
    push_enum!(
        values,
        ares_sockfunc_flags_t {
            ARES_SOCKFUNC_FLAG_NONBLOCKING
        }
    );
    push_enum!(
        values,
        ares_socket_opt_t {
            ARES_SOCKET_OPT_SENDBUF_SIZE,
            ARES_SOCKET_OPT_RECVBUF_SIZE,
            ARES_SOCKET_OPT_BIND_DEVICE,
            ARES_SOCKET_OPT_TCP_FASTOPEN,
        }
    );
    push_enum!(
        values,
        ares_socket_connect_flags_t {
            ARES_SOCKET_CONN_TCP_FASTOPEN
        }
    );
    push_enum!(
        values,
        ares_socket_bind_flags_t {
            ARES_SOCKET_BIND_TCP,
            ARES_SOCKET_BIND_CLIENT
        }
    );
    push_enum!(
        values,
        ares_fd_eventflag_t {
            ARES_FD_EVENT_NONE,
            ARES_FD_EVENT_READ,
            ARES_FD_EVENT_WRITE,
        }
    );
    push_enum!(
        values,
        ares_process_flag_t {
            ARES_PROCESS_FLAG_NONE,
            ARES_PROCESS_FLAG_SKIP_NON_FD,
        }
    );
    push_enum!(
        values,
        ares_dns_rec_type_t {
            ARES_REC_TYPE_A,
            ARES_REC_TYPE_NS,
            ARES_REC_TYPE_CNAME,
            ARES_REC_TYPE_SOA,
            ARES_REC_TYPE_PTR,
            ARES_REC_TYPE_HINFO,
            ARES_REC_TYPE_MX,
            ARES_REC_TYPE_TXT,
            ARES_REC_TYPE_SIG,
            ARES_REC_TYPE_AAAA,
            ARES_REC_TYPE_SRV,
            ARES_REC_TYPE_NAPTR,
            ARES_REC_TYPE_OPT,
            ARES_REC_TYPE_TLSA,
            ARES_REC_TYPE_SVCB,
            ARES_REC_TYPE_HTTPS,
            ARES_REC_TYPE_ANY,
            ARES_REC_TYPE_URI,
            ARES_REC_TYPE_CAA,
            ARES_REC_TYPE_RAW_RR,
        }
    );
    push_enum!(
        values,
        ares_dns_class_t {
            ARES_CLASS_IN,
            ARES_CLASS_CHAOS,
            ARES_CLASS_HESIOD,
            ARES_CLASS_HESOID,
            ARES_CLASS_NONE,
            ARES_CLASS_ANY,
        }
    );
    push_enum!(
        values,
        ares_dns_section_t {
            ARES_SECTION_ANSWER,
            ARES_SECTION_AUTHORITY,
            ARES_SECTION_ADDITIONAL,
        }
    );
    push_enum!(
        values,
        ares_dns_opcode_t {
            ARES_OPCODE_QUERY,
            ARES_OPCODE_IQUERY,
            ARES_OPCODE_STATUS,
            ARES_OPCODE_NOTIFY,
            ARES_OPCODE_UPDATE,
        }
    );
    push_enum!(
        values,
        ares_dns_flags_t {
            ARES_FLAG_QR,
            ARES_FLAG_AA,
            ARES_FLAG_TC,
            ARES_FLAG_RD,
            ARES_FLAG_RA,
            ARES_FLAG_AD,
            ARES_FLAG_CD,
        }
    );
    push_enum!(
        values,
        ares_dns_rcode_t {
            ARES_RCODE_NOERROR,
            ARES_RCODE_FORMERR,
            ARES_RCODE_SERVFAIL,
            ARES_RCODE_NXDOMAIN,
            ARES_RCODE_NOTIMP,
            ARES_RCODE_REFUSED,
            ARES_RCODE_YXDOMAIN,
            ARES_RCODE_YXRRSET,
            ARES_RCODE_NXRRSET,
            ARES_RCODE_NOTAUTH,
            ARES_RCODE_NOTZONE,
            ARES_RCODE_DSOTYPEI,
            ARES_RCODE_BADSIG,
            ARES_RCODE_BADKEY,
            ARES_RCODE_BADTIME,
            ARES_RCODE_BADMODE,
            ARES_RCODE_BADNAME,
            ARES_RCODE_BADALG,
            ARES_RCODE_BADTRUNC,
            ARES_RCODE_BADCOOKIE,
        }
    );
    push_enum!(
        values,
        ares_dns_datatype_t {
            ARES_DATATYPE_INADDR,
            ARES_DATATYPE_INADDR6,
            ARES_DATATYPE_U8,
            ARES_DATATYPE_U16,
            ARES_DATATYPE_U32,
            ARES_DATATYPE_NAME,
            ARES_DATATYPE_STR,
            ARES_DATATYPE_BIN,
            ARES_DATATYPE_BINP,
            ARES_DATATYPE_OPT,
            ARES_DATATYPE_ABINP,
        }
    );
    push_enum!(
        values,
        ares_dns_rr_key_t {
            ARES_RR_A_ADDR,
            ARES_RR_NS_NSDNAME,
            ARES_RR_CNAME_CNAME,
            ARES_RR_SOA_MNAME,
            ARES_RR_SOA_RNAME,
            ARES_RR_SOA_SERIAL,
            ARES_RR_SOA_REFRESH,
            ARES_RR_SOA_RETRY,
            ARES_RR_SOA_EXPIRE,
            ARES_RR_SOA_MINIMUM,
            ARES_RR_PTR_DNAME,
            ARES_RR_HINFO_CPU,
            ARES_RR_HINFO_OS,
            ARES_RR_MX_PREFERENCE,
            ARES_RR_MX_EXCHANGE,
            ARES_RR_TXT_DATA,
            ARES_RR_SIG_TYPE_COVERED,
            ARES_RR_SIG_ALGORITHM,
            ARES_RR_SIG_LABELS,
            ARES_RR_SIG_ORIGINAL_TTL,
            ARES_RR_SIG_EXPIRATION,
            ARES_RR_SIG_INCEPTION,
            ARES_RR_SIG_KEY_TAG,
            ARES_RR_SIG_SIGNERS_NAME,
            ARES_RR_SIG_SIGNATURE,
            ARES_RR_AAAA_ADDR,
            ARES_RR_SRV_PRIORITY,
            ARES_RR_SRV_WEIGHT,
            ARES_RR_SRV_PORT,
            ARES_RR_SRV_TARGET,
            ARES_RR_NAPTR_ORDER,
            ARES_RR_NAPTR_PREFERENCE,
            ARES_RR_NAPTR_FLAGS,
            ARES_RR_NAPTR_SERVICES,
            ARES_RR_NAPTR_REGEXP,
            ARES_RR_NAPTR_REPLACEMENT,
            ARES_RR_OPT_UDP_SIZE,
            ARES_RR_OPT_VERSION,
            ARES_RR_OPT_FLAGS,
            ARES_RR_OPT_OPTIONS,
            ARES_RR_TLSA_CERT_USAGE,
            ARES_RR_TLSA_SELECTOR,
            ARES_RR_TLSA_MATCH,
            ARES_RR_TLSA_DATA,
            ARES_RR_SVCB_PRIORITY,
            ARES_RR_SVCB_TARGET,
            ARES_RR_SVCB_PARAMS,
            ARES_RR_HTTPS_PRIORITY,
            ARES_RR_HTTPS_TARGET,
            ARES_RR_HTTPS_PARAMS,
            ARES_RR_URI_PRIORITY,
            ARES_RR_URI_WEIGHT,
            ARES_RR_URI_TARGET,
            ARES_RR_CAA_CRITICAL,
            ARES_RR_CAA_TAG,
            ARES_RR_CAA_VALUE,
            ARES_RR_RAW_RR_TYPE,
            ARES_RR_RAW_RR_DATA,
        }
    );
    push_enum!(
        values,
        ares_tlsa_usage_t {
            ARES_TLSA_USAGE_CA,
            ARES_TLSA_USAGE_SERVICE,
            ARES_TLSA_USAGE_TRUSTANCHOR,
            ARES_TLSA_USAGE_DOMAIN,
        }
    );
    push_enum!(
        values,
        ares_tlsa_selector_t {
            ARES_TLSA_SELECTOR_FULL,
            ARES_TLSA_SELECTOR_SUBJPUBKEYINFO,
        }
    );
    push_enum!(
        values,
        ares_tlsa_match_t {
            ARES_TLSA_MATCH_EXACT,
            ARES_TLSA_MATCH_SHA256,
            ARES_TLSA_MATCH_SHA512,
        }
    );
    push_enum!(
        values,
        ares_svcb_param_t {
            ARES_SVCB_PARAM_MANDATORY,
            ARES_SVCB_PARAM_ALPN,
            ARES_SVCB_PARAM_NO_DEFAULT_ALPN,
            ARES_SVCB_PARAM_PORT,
            ARES_SVCB_PARAM_IPV4HINT,
            ARES_SVCB_PARAM_ECH,
            ARES_SVCB_PARAM_IPV6HINT,
        }
    );
    push_enum!(
        values,
        ares_opt_param_t {
            ARES_OPT_PARAM_LLQ,
            ARES_OPT_PARAM_UL,
            ARES_OPT_PARAM_NSID,
            ARES_OPT_PARAM_DAU,
            ARES_OPT_PARAM_DHU,
            ARES_OPT_PARAM_N3U,
            ARES_OPT_PARAM_EDNS_CLIENT_SUBNET,
            ARES_OPT_PARAM_EDNS_EXPIRE,
            ARES_OPT_PARAM_COOKIE,
            ARES_OPT_PARAM_EDNS_TCP_KEEPALIVE,
            ARES_OPT_PARAM_PADDING,
            ARES_OPT_PARAM_CHAIN,
            ARES_OPT_PARAM_EDNS_KEY_TAG,
            ARES_OPT_PARAM_EXTENDED_DNS_ERROR,
        }
    );
    push_enum!(
        values,
        ares_dns_opt_datatype_t {
            ARES_OPT_DATATYPE_NONE,
            ARES_OPT_DATATYPE_STR_LIST,
            ARES_OPT_DATATYPE_U8_LIST,
            ARES_OPT_DATATYPE_U16,
            ARES_OPT_DATATYPE_U16_LIST,
            ARES_OPT_DATATYPE_U32,
            ARES_OPT_DATATYPE_U32_LIST,
            ARES_OPT_DATATYPE_INADDR4_LIST,
            ARES_OPT_DATATYPE_INADDR6_LIST,
            ARES_OPT_DATATYPE_BIN,
            ARES_OPT_DATATYPE_NAME,
        }
    );
    push_enum!(
        values,
        ares_dns_parse_flags_t {
            ARES_DNS_PARSE_AN_BASE_RAW,
            ARES_DNS_PARSE_NS_BASE_RAW,
            ARES_DNS_PARSE_AR_BASE_RAW,
            ARES_DNS_PARSE_AN_EXT_RAW,
            ARES_DNS_PARSE_NS_EXT_RAW,
            ARES_DNS_PARSE_AR_EXT_RAW,
        }
    );
    #[cfg(cares_has_dnssec_rr_types)]
    {
        push_consts!(
            values,
            ARES_REC_TYPE_DS,
            ARES_REC_TYPE_SSHFP,
            ARES_REC_TYPE_RRSIG,
            ARES_REC_TYPE_NSEC,
            ARES_REC_TYPE_DNSKEY,
            ARES_REC_TYPE_NSEC3,
            ARES_REC_TYPE_NSEC3PARAM,
            ARES_RR_DS_KEY_TAG,
            ARES_RR_DS_ALGORITHM,
            ARES_RR_DS_DIGEST_TYPE,
            ARES_RR_DS_DIGEST,
            ARES_RR_SSHFP_ALGORITHM,
            ARES_RR_SSHFP_FP_TYPE,
            ARES_RR_SSHFP_FINGERPRINT,
            ARES_RR_RRSIG_TYPE_COVERED,
            ARES_RR_RRSIG_ALGORITHM,
            ARES_RR_RRSIG_LABELS,
            ARES_RR_RRSIG_ORIGINAL_TTL,
            ARES_RR_RRSIG_EXPIRATION,
            ARES_RR_RRSIG_INCEPTION,
            ARES_RR_RRSIG_KEY_TAG,
            ARES_RR_RRSIG_SIGNERS_NAME,
            ARES_RR_RRSIG_SIGNATURE,
            ARES_RR_NSEC_NEXT_DOMAIN,
            ARES_RR_NSEC_TYPE_BIT_MAPS,
            ARES_RR_DNSKEY_FLAGS,
            ARES_RR_DNSKEY_PROTOCOL,
            ARES_RR_DNSKEY_ALGORITHM,
            ARES_RR_DNSKEY_PUBLIC_KEY,
            ARES_RR_NSEC3_HASH_ALGORITHM,
            ARES_RR_NSEC3_FLAGS,
            ARES_RR_NSEC3_ITERATIONS,
            ARES_RR_NSEC3_SALT,
            ARES_RR_NSEC3_NEXT_HASHED_OWNER,
            ARES_RR_NSEC3_TYPE_BIT_MAPS,
            ARES_RR_NSEC3PARAM_HASH_ALGORITHM,
            ARES_RR_NSEC3PARAM_FLAGS,
            ARES_RR_NSEC3PARAM_ITERATIONS,
            ARES_RR_NSEC3PARAM_SALT,
        );
        push_enum!(
            values,
            ares_sshfp_algorithm_t {
                ARES_SSHFP_ALGORITHM_RSA,
                ARES_SSHFP_ALGORITHM_DSA,
                ARES_SSHFP_ALGORITHM_ECDSA,
                ARES_SSHFP_ALGORITHM_ED25519,
                ARES_SSHFP_ALGORITHM_ED448,
            }
        );
        push_enum!(
            values,
            ares_sshfp_fp_type_t {
                ARES_SSHFP_FP_SHA1,
                ARES_SSHFP_FP_SHA256,
            }
        );
        push_enum!(
            values,
            ares_dnssec_algorithm_t {
                ARES_DNSSEC_ALGORITHM_RSAMD5,
                ARES_DNSSEC_ALGORITHM_DH,
                ARES_DNSSEC_ALGORITHM_DSA,
                ARES_DNSSEC_ALGORITHM_RSASHA1,
                ARES_DNSSEC_ALGORITHM_DSA_NSEC3_SHA1,
                ARES_DNSSEC_ALGORITHM_RSASHA1_NSEC3_SHA1,
                ARES_DNSSEC_ALGORITHM_RSASHA256,
                ARES_DNSSEC_ALGORITHM_RSASHA512,
                ARES_DNSSEC_ALGORITHM_ECC_GOST,
                ARES_DNSSEC_ALGORITHM_ECDSAP256SHA256,
                ARES_DNSSEC_ALGORITHM_ECDSAP384SHA384,
                ARES_DNSSEC_ALGORITHM_ED25519,
                ARES_DNSSEC_ALGORITHM_ED448,
                ARES_DNSSEC_ALGORITHM_INDIRECT,
                ARES_DNSSEC_ALGORITHM_PRIVATEDNS,
                ARES_DNSSEC_ALGORITHM_PRIVATEOID,
            }
        );
        push_enum!(
            values,
            ares_ds_digest_t {
                ARES_DS_DIGEST_SHA1,
                ARES_DS_DIGEST_SHA256,
                ARES_DS_DIGEST_GOST,
                ARES_DS_DIGEST_SHA384,
            }
        );
        push_enum!(
            values,
            ares_nsec3_hash_t {
                ARES_NSEC3_HASH_SHA1
            }
        );
        push_consts!(
            values,
            ARES_SVCB_PARAM_DOHPATH,
            ARES_SVCB_PARAM_OHTTP,
            ARES_OPT_DATATYPE_UTF8_STR,
        );
    }
    values
}
