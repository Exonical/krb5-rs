//! Address, sequence-number, and authdata helpers shared by the AP
//! request/reply and safe/priv paths (mk_faddr.c, addr_srch.c,
//! privsafe.c, rd_req_dec.c, mk_req_ext.c).

use super::*;

/// Combine an address and port address into an ADDRTYPE_ADDRPORT
/// "full address" (os/mk_faddr.c:38-85 `krb5_make_fulladdr`).
pub(super) fn make_fulladdr(addr: &HostAddress, port: &HostAddress) -> HostAddress {
    let mut contents = Vec::with_capacity(addr.address.len() + port.address.len() + 16);
    contents.extend_from_slice(&[0, 0]);
    contents.extend_from_slice(&(addr.addr_type as i16).to_le_bytes());
    contents.extend_from_slice(&(addr.address.len() as i32).to_le_bytes());
    contents.extend_from_slice(&addr.address);
    contents.extend_from_slice(&[0, 0]);
    contents.extend_from_slice(&(port.addr_type as i16).to_le_bytes());
    contents.extend_from_slice(&(port.address.len() as i32).to_le_bytes());
    contents.extend_from_slice(&port.address);
    HostAddress {
        addr_type: ADDRTYPE_ADDRPORT,
        address: OctetString::from(contents),
    }
}

pub(super) fn address_compare(a: &HostAddress, b: &HostAddress) -> bool {
    a.addr_type == b.addr_type && a.address == b.address
}

/// MIT `krb5_address_search` (addr_srch.c): a NULL list matches anything;
/// a list containing only a NetBIOS address counts as empty.
pub(super) fn address_search(addr: &HostAddress, list: Option<&[HostAddress]>) -> bool {
    match list {
        None => true,
        Some(l) if l.len() == 1 && l[0].addr_type == ADDRTYPE_NETBIOS => true,
        Some(l) => l.iter().any(|a| address_compare(addr, a)),
    }
}

/// DER APPLICATION tag bytes of KRB-SAFE, KRB-PRIV and KRB-CRED
/// (RFC 4120 §5.6.1, §5.7.1, §5.8.1).
pub(super) const KRB_SAFE_TAG: u8 = 0x74;
pub(super) const KRB_PRIV_TAG: u8 = 0x75;
pub(super) const KRB_CRED_TAG: u8 = 0x76;

/// Replay-cache tag for an encrypted message: the trailing checksum-length
/// bytes of its ciphertext (rc_base.c:147 `k5_rc_tag_from_ciphertext`).
pub(super) fn replay_tag(profile: &dyn EtypeProfile, cipher: &[u8]) -> Vec<u8> {
    cipher[cipher.len() - profile.checksum_size()..].to_vec()
}

/// privsafe.c:206-223 `chk_heimdal_seqnum`.
pub(super) fn chk_heimdal_seqnum(exp_seq: u32, in_seq: u32) -> bool {
    ((exp_seq & 0xFF800000) == 0x00800000
        && (in_seq & 0xFF800000) == 0xFF800000
        && (in_seq & 0x00FFFFFF) == exp_seq)
        || ((exp_seq & 0xFFFF8000) == 0x00008000
            && (in_seq & 0xFFFF8000) == 0xFFFF8000
            && (in_seq & 0x0000FFFF) == exp_seq)
        || ((exp_seq & 0xFFFFFF80) == 0x00000080
            && (in_seq & 0xFFFFFF80) == 0xFFFFFF80
            && (in_seq & 0x000000FF) == exp_seq)
}

/// Extract the RFC 4537 etype list from authenticator authdata
/// (rd_req_dec.c:906-960 `decode_etype_list`): AD_IF_RELEVANT is
/// unwrapped; a bare AD_ETYPE_NEGOTIATION element is also accepted.
pub(super) fn decode_etype_list(auth: &Authenticator) -> Vec<i32> {
    let Some(ad) = &auth.authorization_data else {
        return Vec::new();
    };
    for el in ad {
        match el.ad_type {
            AD_IF_RELEVANT => {
                if let Ok(inner) = rasn::der::decode::<Vec<AuthorizationDataElement>>(&el.ad_data) {
                    for e in inner {
                        if e.ad_type == AD_ETYPE_NEGOTIATION {
                            if let Ok(list) = rasn::der::decode::<Vec<i32>>(&e.ad_data) {
                                return list;
                            }
                        }
                    }
                }
            }
            AD_ETYPE_NEGOTIATION => {
                if let Ok(list) = rasn::der::decode::<Vec<i32>>(&el.ad_data) {
                    return list;
                }
            }
            _ => {}
        }
    }
    Vec::new()
}

/// `negotiate_etype` (rd_req_dec.c:855-904): the mandatory segment
/// (from `mandatory_index` on — subkey and session etypes) must each be
/// permitted, then `permitted` is iterated in preference order and the
/// first permitted etype present anywhere in `desired` is negotiated.
///
/// `permitted == None` means PERMIT_ALL. MIT's own PERMIT_ALL path always
/// returns KRB5_NOPERM_ETYPE because the empty permitted list fails the
/// mandatory check (no MIT client relies on it), so we diverge there:
/// first desired wins, no mandatory check.
pub(super) fn negotiate_etype(
    desired: &[i32],
    mandatory_index: usize,
    permitted: Option<&[i32]>,
) -> Result<i32, ApError> {
    let Some(permitted) = permitted else {
        return desired.first().copied().ok_or(ApError::NoPermEtype);
    };
    for e in &desired[mandatory_index.min(desired.len())..] {
        if !permitted.contains(e) {
            return Err(ApError::NoPermEtype);
        }
    }
    for p in permitted {
        if desired.contains(p) {
            return Ok(*p);
        }
    }
    Err(ApError::NoPermEtype)
}

/// mk_req_ext.c:332-405 `make_ap_authdata` + `make_etype_list`: build the
/// AD_IF_RELEVANT element holding AD_ETYPE_NEGOTIATION and/or
/// AD_AP_OPTIONS entries.
pub(super) fn make_ap_authdata(
    desired: Option<&[i32]>,
    tkt_etype: i32,
    cbt: bool,
) -> Result<Option<AuthorizationDataElement>, Krb5Error> {
    let mut inner: Vec<AuthorizationDataElement> = Vec::new();
    if let Some(desired) = desired {
        if desired.first() != Some(&tkt_etype) {
            let mut count = desired.len();
            for (i, _) in desired.iter().enumerate() {
                if i > 0 && desired[i - 1] == tkt_etype {
                    count = i;
                    break;
                }
            }
            let list: Vec<i32> = desired[..count].to_vec();
            inner.push(AuthorizationDataElement {
                ad_type: AD_ETYPE_NEGOTIATION,
                ad_data: OctetString::from(rasn::der::encode(&list)?),
            });
        }
    }
    if cbt {
        inner.push(AuthorizationDataElement::cbt_ap_option());
    }
    if inner.is_empty() {
        return Ok(None);
    }
    Ok(Some(AuthorizationDataElement {
        ad_type: AD_IF_RELEVANT,
        ad_data: OctetString::from(rasn::der::encode(&inner)?),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_tag_is_trailing_checksum_length_of_ciphertext() {
        for etype in [17, 18, 19, 20] {
            let profile = find_etype(etype).expect("etype");
            let key = generate_random(profile.key_length());
            let cksum_len = profile.checksum(&key, 0, &[]).expect("checksum").len();
            let cipher = profile
                .encrypt(&key, key_usage::KRB_PRIV_ENCPART, b"user data")
                .expect("encrypt");
            assert_eq!(
                replay_tag(profile, &cipher),
                cipher[cipher.len() - cksum_len..]
            );
        }
    }

    #[test]
    fn make_ap_authdata_cbt_wire_form() {
        let el = make_ap_authdata(None, 18, true).expect("ok").expect("ok");
        assert_eq!(el.ad_type, 1);
        let inner = rasn::der::decode::<Vec<AuthorizationDataElement>>(&el.ad_data).expect("ok");
        assert_eq!(inner.len(), 1);
        assert_eq!(inner[0].ad_type, 143);
        assert_eq!(inner[0].ad_data.as_ref(), [0x00, 0x40, 0x00, 0x00]);
        assert!(inner[0].is_cbt_ap_option());
    }

    #[test]
    fn make_ap_authdata_etype_list_round_trips() {
        let el = make_ap_authdata(Some(&[17, 18]), 18, false)
            .expect("ok")
            .expect("ok");
        let inner = rasn::der::decode::<Vec<AuthorizationDataElement>>(&el.ad_data).expect("ok");
        assert_eq!(inner.len(), 1);
        assert_eq!(inner[0].ad_type, 129);
        assert!(!inner[0].is_cbt_ap_option());
        assert!(make_ap_authdata(Some(&[18]), 18, false)
            .expect("ok")
            .is_none());
    }

    #[test]
    fn is_cbt_ap_option_requires_exact_value() {
        let mut el = AuthorizationDataElement::cbt_ap_option();
        assert!(el.is_cbt_ap_option());
        el.ad_data = OctetString::from(0x4001u32.to_le_bytes().to_vec());
        assert!(!el.is_cbt_ap_option());
        el = AuthorizationDataElement::cbt_ap_option();
        el.ad_type = 1;
        assert!(!el.is_cbt_ap_option());
    }

    #[test]
    fn auth_data_type_ap_options() {
        assert_eq!(AuthDataType::try_from(143), Ok(AuthDataType::ApOptions));
        assert_eq!(AD_AP_OPTIONS, 143);
        assert_eq!(AD_ETYPE_NEGOTIATION, 129);
        assert_eq!(AD_IF_RELEVANT, 1);
    }
}
