"""Author all 11 Protocol IR 0.6 modules and `model/tcpip-stack-system.json` declaratively."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FRAMEWORK = ROOT.parent / "Formal-Spec-Agent"


def _load_builder(framework: Path):
    f = str(framework.resolve())
    if f not in sys.path:
        sys.path.insert(0, f)
    from formal_spec_agent import ir_builder as B
    return B


def _csum_pseudo(B, src_ip, dst_ip, proto_num, l4_zero):
    return B.csum16(B.b_concat(src_ip, dst_ip, B.bytes_lit([0, proto_num]), B.pack16be(B.b_len(l4_zero)), l4_zero))


def _splice_2b(B, buf, offset, val16):
    p = B.pack16be(val16)
    return B.b_concat(B.b_slice(buf, 0, offset), p, B.b_slice(buf, offset + 2, B.sub_(B.b_len(buf), offset + 2)))


def _udp_build_pkt(B, src_ip, dst_ip, src_port, dst_port, data):
    ulen = B.add_(8, B.b_len(data))
    zero = B.b_concat(B.pack16be(src_port), B.pack16be(dst_port), B.pack16be(ulen), B.bytes_lit([0, 0]), data)
    raw_chk = _csum_pseudo(B, src_ip, dst_ip, 17, zero)
    chk = B.ite_(B.eq_(raw_chk, 0), 65535, raw_chk)
    return B.b_concat(B.pack16be(src_port), B.pack16be(dst_port), B.pack16be(ulen), B.pack16be(chk), data)


def _tcp_build_seg_opts(B, src_ip, dst_ip, src_port, dst_port, seq_expr, ack_expr, flags_expr, wnd_expr, opts_expr, payload):
    doff_byte = B.add_(80, B.mul_(4, B.b_len(opts_expr)))
    hdr_prefix = B.b_concat(
        B.pack16be(src_port),
        B.pack16be(dst_port),
        B.pack_seq32be(seq_expr),
        B.pack_seq32be(ack_expr),
        B.pack8(doff_byte),
        B.pack8(flags_expr),
        B.pack16be(wnd_expr),
    )
    hdr_tail = B.b_concat(B.bytes_lit([0, 0]), opts_expr)
    hdr_zero = B.b_concat(hdr_prefix, B.bytes_lit([0, 0]), hdr_tail)
    seg_len = B.add_(20, B.b_len(opts_expr), B.b_len(payload))
    pseudo = B.b_concat(src_ip, dst_ip, B.bytes_lit([0, 6]), B.pack16be(seg_len), hdr_zero, payload)
    chk = B.csum16(pseudo)
    return B.b_concat(hdr_prefix, B.pack16be(chk), hdr_tail, payload)


def _tcp_build_seg(B, src_ip, dst_ip, src_port, dst_port, seq_expr, ack_expr, flags_expr, wnd_expr, mss_opt, payload):
    opts = B.b_concat(B.bytes_lit([2, 4]), B.pack16be(mss_opt)) if mss_opt is not None else B.bytes_lit([])
    return _tcp_build_seg_opts(B, src_ip, dst_ip, src_port, dst_port, seq_expr, ack_expr, flags_expr, wnd_expr, opts, payload)


def _igmp_build_pkt(B, msg_type, max_resp_ds, group_ip):
    hdr0 = B.b_concat(B.pack8(msg_type), B.pack8(max_resp_ds), B.bytes_lit([0, 0]), group_ip)
    chk = B.csum16(hdr0)
    return B.b_concat(B.pack8(msg_type), B.pack8(max_resp_ds), B.pack16be(chk), group_ip)


def _ipv6_build_pkt(B, src_ip, dst_ip, hlim, next_hdr, payload):
    plen = B.b_len(payload)
    hdr = B.b_concat(
        B.bytes_lit([0x60, 0x00, 0x00, 0x00]),
        B.pack16be(plen),
        B.pack8(next_hdr),
        B.pack8(hlim),
        B.b_slice(src_ip, 0, 16),
        B.b_slice(dst_ip, 0, 16),
    )
    return B.b_concat(hdr, payload)


def _icmpv6_build_pkt(B, src_ip, dst_ip, mtype, mcode, body):
    pkt0 = B.b_concat(B.pack8(mtype), B.pack8(mcode), B.bytes_lit([0, 0]), body)
    chk = _csum_pseudo(B, src_ip, dst_ip, 58, pkt0)
    return B.b_concat(B.pack8(mtype), B.pack8(mcode), B.pack16be(chk), body)


def _eui64_ll(B, mac):
    b0 = B.u8(mac, 0)
    b0_ul = B.ite_(_u8_has_bit(B, b0, 2), B.sub_(b0, 2), B.add_(b0, 2))
    return B.b_concat(
        B.bytes_lit([0xFE, 0x80, 0, 0, 0, 0, 0, 0]),
        B.pack8(b0_ul),
        B.b_slice(mac, 1, 2),
        B.bytes_lit([0xFF, 0xFE]),
        B.b_slice(mac, 3, 3),
    )


def _sol_node_mcast(B, ip16):
    return B.b_concat(B.bytes_lit([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xFF]), B.b_slice(ip16, 13, 3))


def _vlan_hdr(B, vlan_tci):
    if vlan_tci is None:
        return B.bytes_lit([])
    return B.ite_(B.gt_(vlan_tci, 0), B.b_concat(B.bytes_lit([0x81, 0x00]), B.pack16be(vlan_tci)), B.bytes_lit([]))


def _mcast6_eth_frame(B, dst_ip16, local_mac, ip6_pkt, vlan_tci=None):
    parts = [
        B.bytes_lit([0x33, 0x33]),
        B.b_slice(dst_ip16, 12, 4),
        B.b_slice(local_mac, 0, 6),
    ]
    if vlan_tci is not None:
        parts.append(_vlan_hdr(B, vlan_tci))
    parts.extend([B.bytes_lit([0x86, 0xDD]), ip6_pkt])
    return B.b_concat(*parts)


def _ndp_ns_frame(B, src_ip16, src_mac, target_ip16, include_sllao=True, dst_ip16=None, dst_mac=None, vlan_tci=None):
    dst_ip_e = dst_ip16 if dst_ip16 is not None else _sol_node_mcast(B, target_ip16)
    sllao = B.b_concat(B.bytes_lit([1, 1]), B.b_slice(src_mac, 0, 6)) if include_sllao else B.bytes_lit([])
    body = B.b_concat(B.bytes_lit([0, 0, 0, 0]), B.b_slice(target_ip16, 0, 16), sllao)
    icmp = _icmpv6_build_pkt(B, src_ip16, dst_ip_e, 135, 0, body)
    ip6 = _ipv6_build_pkt(B, src_ip16, dst_ip_e, 255, 58, icmp)
    if dst_mac is not None:
        return _eth_unicast6_frame(B, dst_mac, src_mac, ip6, vlan_tci=vlan_tci)
    return _mcast6_eth_frame(B, dst_ip_e, src_mac, ip6, vlan_tci=vlan_tci)


def _ndp_na_frame(B, src_ip16, src_mac, dst_ip16, dst_mac_or_none, target_ip16, flags_b0, vlan_tci=None):
    body = B.b_concat(
        B.pack8(flags_b0),
        B.bytes_lit([0, 0, 0]),
        B.b_slice(target_ip16, 0, 16),
        B.bytes_lit([2, 1]),
        B.b_slice(src_mac, 0, 6),
    )
    icmp = _icmpv6_build_pkt(B, src_ip16, dst_ip16, 136, 0, body)
    ip6 = _ipv6_build_pkt(B, src_ip16, dst_ip16, 255, 58, icmp)
    if dst_mac_or_none is None:
        return _mcast6_eth_frame(B, dst_ip16, src_mac, ip6, vlan_tci=vlan_tci)
    return _eth_unicast6_frame(B, dst_mac_or_none, src_mac, ip6, vlan_tci=vlan_tci)


def _ndp_rs_frame(B, src_ip16, src_mac, vlan_tci=None):
    all_routers = B.bytes_lit([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
    body = B.b_concat(B.bytes_lit([0, 0, 0, 0, 1, 1]), B.b_slice(src_mac, 0, 6))
    icmp = _icmpv6_build_pkt(B, src_ip16, all_routers, 133, 0, body)
    ip6 = _ipv6_build_pkt(B, src_ip16, all_routers, 255, 58, icmp)
    return _mcast6_eth_frame(B, all_routers, src_mac, ip6, vlan_tci=vlan_tci)


def _mldv2_report_icmp6(B, src_ip, dst_ip, rec_type, group_ip):
    body = B.b_concat(
        B.bytes_lit([0, 0, 0, 1]),
        B.pack8(rec_type),
        B.bytes_lit([0, 0, 0]),
        B.b_slice(group_ip, 0, 16),
    )
    return _icmpv6_build_pkt(B, src_ip, dst_ip, 143, 0, body)


def _hbh_router_alert_mld(B):
    return B.bytes_lit([58, 0, 5, 2, 0, 0, 1, 0])


def _udp_ulen(B, p):
    return B.u16be(p, 4)


def _udp_chk_raw(B, p):
    return B.u16be(p, 6)


def _udp_valid(B, sip, dip, p, require_csum=False):
    ulen = _udp_ulen(B, p)
    csum_ok = B.eq_(_csum_pseudo(B, sip, dip, 17, B.b_slice(p, 0, ulen)), 0)
    chk_rule = B.and_(B.ne_(_udp_chk_raw(B, p), 0), csum_ok) if require_csum else B.or_(B.eq_(_udp_chk_raw(B, p), 0), csum_ok)
    return B.and_(B.ge_(B.b_len(p), 8), B.ge_(ulen, 8), B.le_(ulen, B.b_len(p)), chk_rule)


def _tcp_doff(B, p):
    return B.mul_(B.u8_hi_nibble(B.u8(p, 12)), 4)


def _tcp_valid(B, sip, dip, p):
    doff = _tcp_doff(B, p)
    return B.and_(B.ge_(B.b_len(p), 20), B.ge_(doff, 20), B.le_(doff, B.b_len(p)), B.eq_(_csum_pseudo(B, sip, dip, 6, p), 0))


def _scan_tcp_opts_buf(B, buf, base_off_expr, tot_end_expr):
    base_v = B.var("_to_base")
    off = B.var("_to_off")
    end_v = B.var("_to_end")
    in_opt = B.lt_(off, end_v)
    k_v = B.var("_to_k")
    l_v = B.var("_to_l")
    step = B.ite_(
        B.not_(in_opt), 0,
        B.ite_(B.eq_(k_v, 0), B.sub_(end_v, off), B.ite_(B.eq_(k_v, 1), 1, B.max_(l_v, 2))),
    )
    acts = [
        B.act_set("_to_base", base_off_expr),
        B.act_set("_to_off", B.add_(base_v, 20)),
        B.act_set("_to_end", B.min_(tot_end_expr, B.add_(base_v, B.mul_(B.u8_hi_nibble(B.u8(buf, B.add_(base_v, 12))), 4)))),
        B.act_set("_to_fl", B.u8(buf, B.add_(base_v, 13))),
        B.act_set("_to_tot", tot_end_expr),
        B.act_set("_to_mss", 0),
        B.act_set("_to_ws", -1),
        B.act_set("_to_sack_ok", 0),
        B.act_set("_to_has_sack", 0),
        B.act_set("_to_sack_cnt", 0),
        B.act_set("_to_sack_l", B.seq_lit(0)),
        B.act_set("_to_sack_r", B.seq_lit(0)),
        B.act_set("_to_sack2_l", B.seq_lit(0)),
        B.act_set("_to_sack2_r", B.seq_lit(0)),
        B.act_set("_to_sack3_l", B.seq_lit(0)),
        B.act_set("_to_sack3_r", B.seq_lit(0)),
        B.act_set("_to_has_ts", 0),
        B.act_set("_to_tsval", 0),
        B.act_set("_to_tsecr", 0),
    ]
    k2 = B.and_(in_opt, B.eq_(k_v, 2), B.eq_(l_v, 4), B.le_(B.add_(off, 4), end_v))
    k3 = B.and_(in_opt, B.eq_(k_v, 3), B.eq_(l_v, 3), B.le_(B.add_(off, 3), end_v))
    k4 = B.and_(in_opt, B.eq_(k_v, 4), B.eq_(l_v, 2), B.le_(B.add_(off, 2), end_v))
    k5 = B.and_(in_opt, B.eq_(k_v, 5), B.ge_(l_v, 10), B.le_(B.add_(off, 10), end_v))
    k5_2 = B.and_(in_opt, B.eq_(k_v, 5), B.ge_(l_v, 18), B.le_(B.add_(off, 18), end_v))
    k5_3 = B.and_(in_opt, B.eq_(k_v, 5), B.ge_(l_v, 26), B.le_(B.add_(off, 26), end_v))
    k8 = B.and_(in_opt, B.eq_(k_v, 8), B.eq_(l_v, 10), B.le_(B.add_(off, 10), end_v))
    for _ in range(6):
        acts.extend([
            B.act_set("_to_k", B.ite_(in_opt, B.u8(buf, off), 0)),
            B.act_set("_to_l", B.ite_(in_opt, B.u8(buf, B.add_(off, 1)), 0)),
            B.act_set("_to_mss", B.ite_(k2, B.u16be(buf, B.add_(off, 2)), B.var("_to_mss"))),
            B.act_set("_to_ws", B.ite_(k3, B.min_(14, B.u8(buf, B.add_(off, 2))), B.var("_to_ws"))),
            B.act_set("_to_sack_ok", B.ite_(k4, 1, B.var("_to_sack_ok"))),
            B.act_set("_to_has_sack", B.ite_(k5, 1, B.var("_to_has_sack"))),
            B.act_set("_to_sack_cnt", B.ite_(k5_3, 3, B.ite_(k5_2, 2, B.ite_(k5, 1, B.var("_to_sack_cnt"))))),
            B.act_set("_to_sack_l", B.ite_(k5, B.u32be_seq(buf, B.add_(off, 2)), B.var("_to_sack_l"))),
            B.act_set("_to_sack_r", B.ite_(k5, B.u32be_seq(buf, B.add_(off, 6)), B.var("_to_sack_r"))),
            B.act_set("_to_sack2_l", B.ite_(k5_2, B.u32be_seq(buf, B.add_(off, 10)), B.var("_to_sack2_l"))),
            B.act_set("_to_sack2_r", B.ite_(k5_2, B.u32be_seq(buf, B.add_(off, 14)), B.var("_to_sack2_r"))),
            B.act_set("_to_sack3_l", B.ite_(k5_3, B.u32be_seq(buf, B.add_(off, 18)), B.var("_to_sack3_l"))),
            B.act_set("_to_sack3_r", B.ite_(k5_3, B.u32be_seq(buf, B.add_(off, 22)), B.var("_to_sack3_r"))),
            B.act_set("_to_has_ts", B.ite_(k8, 1, B.var("_to_has_ts"))),
            B.act_set("_to_tsval", B.ite_(k8, B.u32be_int(buf, B.add_(off, 2)), B.var("_to_tsval"))),
            B.act_set("_to_tsecr", B.ite_(k8, B.u32be_int(buf, B.add_(off, 6)), B.var("_to_tsecr"))),
            B.act_set("_to_off", B.add_(off, step)),
        ])
    return acts


def _emit_tcp_rx_at(B, buf, sip, dip):
    base_v = B.var("_to_base")
    end_v = B.var("_to_end")
    fl_v = B.var("_to_fl")
    return B.act_emit(
        "tcp_rx",
        src_ip=sip, dst_ip=dip,
        src_port=B.u16be(buf, base_v), dst_port=B.u16be(buf, B.add_(base_v, 2)),
        seq=B.u32be_seq(buf, B.add_(base_v, 4)), ack=B.u32be_seq(buf, B.add_(base_v, 8)),
        is_fin=_u8_has_bit(B, fl_v, 1), is_syn=_u8_has_bit(B, fl_v, 2),
        is_rst=_u8_has_bit(B, fl_v, 4), is_psh=_u8_has_bit(B, fl_v, 8),
        is_ack=_u8_has_bit(B, fl_v, 16),
        wnd=B.u16be(buf, B.add_(base_v, 14)),
        mss=B.var("_to_mss"),
        ws=B.var("_to_ws"),
        sack_ok=B.ne_(B.var("_to_sack_ok"), 0),
        has_sack=B.ne_(B.var("_to_has_sack"), 0),
        sack_cnt=B.var("_to_sack_cnt"),
        sack_l=B.var("_to_sack_l"),
        sack_r=B.var("_to_sack_r"),
        sack2_l=B.var("_to_sack2_l"),
        sack2_r=B.var("_to_sack2_r"),
        sack3_l=B.var("_to_sack3_l"),
        sack3_r=B.var("_to_sack3_r"),
        has_ts=B.ne_(B.var("_to_has_ts"), 0),
        ts_val=B.var("_to_tsval"),
        ts_ecr=B.var("_to_tsecr"),
        data=B.b_slice(buf, end_v, B.sub_(B.var("_to_tot"), end_v)),
    )


def _ipv4_build_pkt(B, src_ip, dst_ip, ip_id, flags_off_u16, proto, payload, ttl=64):
    tot = B.add_(20, B.b_len(payload))
    ttl_expr = B.pack8(ttl) if not isinstance(ttl, int) else B.bytes_lit([ttl])
    hdr_head = B.b_concat(
        B.bytes_lit([0x45, 0x00]),
        B.pack16be(tot),
        B.pack16be(ip_id),
        B.pack16be(flags_off_u16),
        ttl_expr,
        B.pack8(proto),
    )
    addrs = B.b_concat(src_ip, dst_ip)
    chk = B.csum16(B.b_concat(hdr_head, B.bytes_lit([0, 0]), addrs))
    return B.b_concat(hdr_head, B.pack16be(chk), addrs, payload)


def _icmp_echo_reply(B, req):
    z = B.b_concat(B.bytes_lit([0, 0, 0, 0]), B.b_slice(req, 4, B.sub_(B.b_len(req), 4)))
    chk = B.csum16(z)
    return B.b_concat(B.bytes_lit([0, 0]), B.pack16be(chk), B.b_slice(req, 4, B.sub_(B.b_len(req), 4)))


def _icmp_port_unreach(B, orig_prefix):
    trimmed = B.b_slice(orig_prefix, 0, 68)
    z = B.b_concat(B.bytes_lit([3, 3, 0, 0, 0, 0, 0, 0]), trimmed)
    chk = B.csum16(z)
    return B.b_concat(B.bytes_lit([3, 3]), B.pack16be(chk), B.bytes_lit([0, 0, 0, 0]), trimmed)


def _icmp_time_exceeded(B, orig_prefix):
    trimmed = B.b_slice(orig_prefix, 0, 68)
    z = B.b_concat(B.bytes_lit([11, 1, 0, 0, 0, 0, 0, 0]), trimmed)
    chk = B.csum16(z)
    return B.b_concat(B.bytes_lit([11, 1]), B.pack16be(chk), B.bytes_lit([0, 0, 0, 0]), trimmed)


def _arp_frame(B, op, sha, spa, tha, tpa, eth_dst, vlan_tci=None):
    pad18 = B.bytes_lit([0] * 18)
    parts = [eth_dst, sha]
    if vlan_tci is not None:
        parts.append(_vlan_hdr(B, vlan_tci))
    parts.extend([
        B.bytes_lit([0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 6, 4]),
        B.pack16be(op),
        sha,
        spa,
        tha,
        tpa,
        pad18,
    ])
    return B.b_concat(*parts)


def _u8_has_bit(B, byte_expr, bit):
    """O(1)-AST test for bit in {1,2,4,8,16,32,64,128} on a 0..255 byte."""
    return B.ge_(B.b_at(B.pack8(B.mul_(byte_expr, 128 // bit)), 0), 128)


def _u8_low_nibble(B, byte_expr):
    """O(1)-AST low nibble (`byte & 0x0f`) for a 0..255 byte."""
    return B.sub_(byte_expr, B.mul_(16, B.u8_hi_nibble(byte_expr)))


def _u16_div8(B, u16_expr):
    """Exact `x >> 3` for 0 <= x <= 65535 using big-endian byte split (2 copies)."""
    p = B.pack16be(u16_expr)
    return B.add_(B.mul_(B.b_at(p, 0), 32), B.b_at(B.pack16be(B.mul_(B.b_at(p, 1), 32)), 0))


def _mask_octet_sh(B, m):
    return B.ite_(
        B.eq_(m, 255), 256,
        B.ite_(B.eq_(m, 254), 128,
        B.ite_(B.eq_(m, 252), 64,
        B.ite_(B.eq_(m, 248), 32,
        B.ite_(B.eq_(m, 240), 16,
        B.ite_(B.eq_(m, 224), 8,
        B.ite_(B.eq_(m, 192), 4,
        B.ite_(B.eq_(m, 128), 2, 0))))))),
    )


def _same_subnet_sh(B, ip_a, ip_b, sh_vars):
    def oct_ok(idx):
        a = B.u8(ip_a, idx)
        b = B.u8(ip_b, idx)
        sh = sh_vars[idx]
        return B.eq_(B.b_at(B.pack16be(B.mul_(a, sh)), 0), B.b_at(B.pack16be(B.mul_(b, sh)), 0))
    return B.and_(oct_ok(0), oct_ok(1), oct_ok(2), oct_ok(3))


def build_sys_port(B):
    reqs = {"ARCH.PORT": {"source": "spec/arch/sys-port.md", "interpretation": "OS port abstraction"}}
    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "arch-sys-port",
        "scope": {"terminal_states": [], "excluded": ["host OS syscalls"]},
        "states": ["UNINIT", "READY", "STOPPED"],
        "initial_state": "UNINIT",
        "requirements": reqs,
        "variables": {
            "sem_live": {"type": "int", "initial": 0},
            "mbox_live": {"type": "int", "initial": 0},
            "threads_live": {"type": "int", "initial": 0},
        },
        "events": {
            "port.start": {"origin": "application", "fields": {}},
            "port.stop": {"origin": "application", "fields": {}},
            "port.sem_alloc": {"origin": "application", "fields": {}},
            "port.sem_free": {"origin": "application", "fields": {}},
            "port.mbox_alloc": {"origin": "application", "fields": {}},
            "port.mbox_free": {"origin": "application", "fields": {}},
            "port.thread_spawn": {"origin": "application", "fields": {}},
            "port.thread_join": {"origin": "application", "fields": {}},
        },
        "messages": {},
        "timers": {},
        "transitions": [
            B.rule("SP.START", "UNINIT", "READY", "port.start", True, [], ["ARCH.PORT"]),
            B.rule("SP.RESTART", "STOPPED", "READY", "port.start", True, [], ["ARCH.PORT"]),
            B.rule("SP.STOP", "READY", "STOPPED", "port.stop", True, [], ["ARCH.PORT"]),
            B.rule("SP.SEM_ALLOC", "READY", "READY", "port.sem_alloc", B.lt_(B.var("sem_live"), 256),
                   [B.act_set("sem_live", B.add_(B.var("sem_live"), 1))], ["ARCH.PORT"]),
            B.rule("SP.SEM_FREE", "READY", "READY", "port.sem_free", B.gt_(B.var("sem_live"), 0),
                   [B.act_set("sem_live", B.sub_(B.var("sem_live"), 1))], ["ARCH.PORT"]),
            B.rule("SP.MBOX_ALLOC", "READY", "READY", "port.mbox_alloc", B.lt_(B.var("mbox_live"), 256),
                   [B.act_set("mbox_live", B.add_(B.var("mbox_live"), 1))], ["ARCH.PORT"]),
            B.rule("SP.MBOX_FREE", "READY", "READY", "port.mbox_free", B.gt_(B.var("mbox_live"), 0),
                   [B.act_set("mbox_live", B.sub_(B.var("mbox_live"), 1))], ["ARCH.PORT"]),
            B.rule("SP.THR_SPAWN", "READY", "READY", "port.thread_spawn", B.lt_(B.var("threads_live"), 64),
                   [B.act_set("threads_live", B.add_(B.var("threads_live"), 1))], ["ARCH.PORT"]),
            B.rule("SP.THR_JOIN", "READY", "READY", "port.thread_join", B.gt_(B.var("threads_live"), 0),
                   [B.act_set("threads_live", B.sub_(B.var("threads_live"), 1))], ["ARCH.PORT"]),
        ],
        "invariants": [
            B.inv("SP.SEM_BOUNDS", B.and_(B.ge_(B.var("sem_live"), 0), B.le_(B.var("sem_live"), 256)), ["ARCH.PORT"]),
            B.inv("SP.MBOX_BOUNDS", B.and_(B.ge_(B.var("mbox_live"), 0), B.le_(B.var("mbox_live"), 256)), ["ARCH.PORT"]),
            B.inv("SP.THR_BOUNDS", B.and_(B.ge_(B.var("threads_live"), 0), B.le_(B.var("threads_live"), 64)), ["ARCH.PORT"]),
        ],
    }


def build_frame_pool(B):
    reqs = {"ARCH.POOL": {"source": "spec/arch/frame-pool.md", "interpretation": "Fixed frame pool accounting"}}
    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "arch-frame-pool",
        "scope": {"terminal_states": [], "excluded": ["malloc/free"]},
        "states": ["ACTIVE"],
        "initial_state": "ACTIVE",
        "requirements": reqs,
        "variables": {
            "free_slots": {"type": "int", "initial": 128},
            "used_slots": {"type": "int", "initial": 0},
        },
        "events": {
            "pool.alloc": {"origin": "application", "fields": {}},
            "pool.free": {"origin": "application", "fields": {}},
            "pool.reset": {"origin": "application", "fields": {}},
        },
        "messages": {},
        "timers": {},
        "transitions": [
            B.rule("FP.ALLOC", "ACTIVE", "ACTIVE", "pool.alloc", B.gt_(B.var("free_slots"), 0),
                   [B.act_set("free_slots", B.sub_(B.var("free_slots"), 1)),
                    B.act_set("used_slots", B.add_(B.var("used_slots"), 1))], ["ARCH.POOL"]),
            B.rule("FP.FREE", "ACTIVE", "ACTIVE", "pool.free", B.gt_(B.var("used_slots"), 0),
                   [B.act_set("free_slots", B.add_(B.var("free_slots"), 1)),
                    B.act_set("used_slots", B.sub_(B.var("used_slots"), 1))], ["ARCH.POOL"]),
            B.rule("FP.RESET", "ACTIVE", "ACTIVE", "pool.reset", True,
                   [B.act_set("free_slots", 128), B.act_set("used_slots", 0)], ["ARCH.POOL"]),
        ],
        "invariants": [
            B.inv("FP.CONSERVATION", B.eq_(B.add_(B.var("free_slots"), B.var("used_slots")), 128), ["ARCH.POOL"]),
            B.inv("FP.BOUNDS", B.and_(B.ge_(B.var("free_slots"), 0), B.ge_(B.var("used_slots"), 0)), ["ARCH.POOL"]),
        ],
    }


def build_stack_actor(B):
    reqs = {"ARCH.ACTOR": {"source": "spec/arch/stack-actor.md", "interpretation": "Single-writer stack actor"}}
    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "arch-stack-actor",
        "scope": {"terminal_states": [], "excluded": ["kernel scheduler"]},
        "states": ["STOPPED", "IDLE", "DISPATCHING"],
        "initial_state": "STOPPED",
        "requirements": reqs,
        "variables": {
            "q_depth": {"type": "int", "initial": 0},
            "dispatched_total": {"type": "int", "initial": 0},
        },
        "events": {
            "actor.start": {"origin": "application", "fields": {}},
            "actor.stop": {"origin": "application", "fields": {}},
            "actor.post_rx": {"origin": "application", "fields": {}},
            "actor.post_api": {"origin": "application", "fields": {}},
            "actor.dispatch": {"origin": "application", "fields": {}},
            "actor.complete": {"origin": "application", "fields": {}},
        },
        "messages": {},
        "timers": {},
        "transitions": [
            B.rule("SA.START", "STOPPED", "IDLE", "actor.start", True, [], ["ARCH.ACTOR"]),
            B.rule("SA.STOP", "IDLE", "STOPPED", "actor.stop", True, [B.act_set("q_depth", 0)], ["ARCH.ACTOR"]),
            B.rule("SA.RX_IDLE", "IDLE", "IDLE", "actor.post_rx", B.lt_(B.var("q_depth"), 64),
                   [B.act_set("q_depth", B.add_(B.var("q_depth"), 1))], ["ARCH.ACTOR"]),
            B.rule("SA.RX_BUSY", "DISPATCHING", "DISPATCHING", "actor.post_rx", B.lt_(B.var("q_depth"), 64),
                   [B.act_set("q_depth", B.add_(B.var("q_depth"), 1))], ["ARCH.ACTOR"]),
            B.rule("SA.API_IDLE", "IDLE", "IDLE", "actor.post_api", B.lt_(B.var("q_depth"), 64),
                   [B.act_set("q_depth", B.add_(B.var("q_depth"), 1))], ["ARCH.ACTOR"]),
            B.rule("SA.API_BUSY", "DISPATCHING", "DISPATCHING", "actor.post_api", B.lt_(B.var("q_depth"), 64),
                   [B.act_set("q_depth", B.add_(B.var("q_depth"), 1))], ["ARCH.ACTOR"]),
            B.rule("SA.DISP_QUEUED", "IDLE", "DISPATCHING", "actor.dispatch", B.gt_(B.var("q_depth"), 0),
                   [B.act_set("q_depth", B.sub_(B.var("q_depth"), 1)),
                    B.act_set("dispatched_total", B.add_(B.var("dispatched_total"), 1))], ["ARCH.ACTOR"]),
            B.rule("SA.DISP_TMR", "IDLE", "DISPATCHING", "actor.dispatch", B.eq_(B.var("q_depth"), 0),
                   [B.act_set("dispatched_total", B.add_(B.var("dispatched_total"), 1))], ["ARCH.ACTOR"]),
            B.rule("SA.COMPLETE", "DISPATCHING", "IDLE", "actor.complete", True, [], ["ARCH.ACTOR"]),
        ],
        "invariants": [
            B.inv("SA.Q_BOUNDS", B.and_(B.ge_(B.var("q_depth"), 0), B.le_(B.var("q_depth"), 64)), ["ARCH.ACTOR"]),
            B.inv("SA.TOT_NONNEG", B.ge_(B.var("dispatched_total"), 0), ["ARCH.ACTOR"]),
        ],
    }


def build_arp_neighbor(B):
    reqs = {
        "L2.ARP": {"source": "spec/stack/l2-arp-netif.md", "interpretation": "RFC 826/5227 neighbor cache"},
        "L2.VLAN": {"source": "spec/stack/l2-arp-netif.md", "interpretation": "IEEE 802.1Q VLAN tagging"},
    }
    bcast_mac = B.bytes_lit([255, 255, 255, 255, 255, 255])
    zero_mac = B.bytes_lit([0, 0, 0, 0, 0, 0])
    zero_ip4 = B.bytes_lit([0, 0, 0, 0])
    valid_learn = B.and_(B.eq_(B.b_len(B.ev("ip")), 4), B.ne_(B.ev("ip"), zero_ip4), B.eq_(B.b_len(B.ev("mac")), 6))
    tci_ok = B.and_(B.ge_(B.ev("vlan_tci"), 0), B.le_(B.ev("vlan_tci"), 65535))
    eth_tx = lambda mac, src_mac, pkt, vtci: B.b_concat(mac, src_mac, _vlan_hdr(B, vtci), B.bytes_lit([0x08, 0x00]), B.b_slice(pkt, 0, 1500))
    arp_req = lambda sha, spa, tpa, vtci: _arp_frame(B, 1, sha, spa, zero_mac, tpa, bcast_mac, vlan_tci=vtci)

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "arp-neighbor",
        "scope": {"terminal_states": [], "excluded": ["proxy ARP"]},
        "states": ["FREE", "PENDING", "REACHABLE"],
        "initial_state": "FREE",
        "requirements": reqs,
        "variables": {
            "ip": {"type": "bytes", "initial": []},
            "mac": {"type": "bytes", "initial": []},
            "src_ip": {"type": "bytes", "initial": []},
            "src_mac": {"type": "bytes", "initial": []},
            "pending_pkt": {"type": "bytes", "initial": []},
            "retries": {"type": "int", "initial": 0},
            "vlan_tci": {"type": "int", "initial": 0},
        },
        "events": {
            "arp.resolve_tx": {"origin": "application", "fields": {"ip": "bytes", "src_mac": "bytes", "src_ip": "bytes", "pkt": "bytes", "vlan_tci": "int"}},
            "arp.learn": {"origin": "network", "fields": {"ip": "bytes", "mac": "bytes"}},
            "arp.clear": {"origin": "application", "fields": {}},
            "arp.retry_tmr": {"origin": "timer", "fields": {}},
            "arp.ttl_tmr": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "wire_tx": {"fields": {"frame": "bytes"}},
        },
        "timers": {
            "retry_timer": {"event": "arp.retry_tmr"},
            "ttl_timer": {"event": "arp.ttl_tmr"},
        },
        "transitions": [
            *[B.rule(
                f"ARP.RESOLVE_BCAST_{st}", st, st, "arp.resolve_tx",
                B.and_(tci_ok, B.eq_(B.b_len(B.ev("ip")), 4), B.eq_(B.ev("ip"), B.bytes_lit([255, 255, 255, 255])),
                       B.eq_(B.b_len(B.ev("src_mac")), 6)),
                [B.act_emit("wire_tx", frame=eth_tx(B.bytes_lit([255, 255, 255, 255, 255, 255]),
                                                    B.b_slice(B.ev("src_mac"), 0, 6), B.ev("pkt"), B.ev("vlan_tci")))],
                ["L2.ARP", "L2.VLAN"],
            ) for st in ("FREE", "PENDING", "REACHABLE")],
            *[B.rule(
                f"ARP.RESOLVE_BAD_TCI_{st}", st, st, "arp.resolve_tx",
                B.not_(tci_ok), [], ["L2.VLAN"],
            ) for st in ("FREE", "PENDING", "REACHABLE")],
            B.rule("ARP.RESOLVE_NEW", "FREE", "PENDING", "arp.resolve_tx",
                   B.and_(tci_ok, B.eq_(B.b_len(B.ev("ip")), 4), B.ne_(B.ev("ip"), B.bytes_lit([255, 255, 255, 255])),
                          B.eq_(B.b_len(B.ev("src_mac")), 6), B.eq_(B.b_len(B.ev("src_ip")), 4)),
                   [B.act_set("ip", B.b_slice(B.ev("ip"), 0, 4)),
                    B.act_set("src_mac", B.b_slice(B.ev("src_mac"), 0, 6)),
                    B.act_set("src_ip", B.b_slice(B.ev("src_ip"), 0, 4)),
                    B.act_set("pending_pkt", B.b_slice(B.ev("pkt"), 0, 1500)),
                    B.act_set("retries", 0),
                    B.act_set("vlan_tci", B.ev("vlan_tci")),
                    B.act_arm("retry_timer", 250),
                    B.act_emit("wire_tx", frame=arp_req(B.var("src_mac"), B.var("src_ip"), B.var("ip"), B.ev("vlan_tci")))],
                   ["L2.ARP", "L2.VLAN"]),
            B.rule("ARP.RESOLVE_PEND", "PENDING", "PENDING", "arp.resolve_tx",
                   B.and_(tci_ok, B.not_(B.and_(B.eq_(B.b_len(B.ev("ip")), 4), B.eq_(B.ev("ip"), B.bytes_lit([255, 255, 255, 255])),
                                                B.eq_(B.b_len(B.ev("src_mac")), 6)))),
                   [B.act_set("pending_pkt", B.b_slice(B.ev("pkt"), 0, 1500)),
                    B.act_set("src_mac", B.b_slice(B.ev("src_mac"), 0, 6)),
                    B.act_set("src_ip", B.b_slice(B.ev("src_ip"), 0, 4)),
                    B.act_set("vlan_tci", B.ev("vlan_tci"))],
                   ["L2.ARP", "L2.VLAN"]),
            B.rule("ARP.RESOLVE_HIT", "REACHABLE", "REACHABLE", "arp.resolve_tx",
                   B.and_(tci_ok, B.eq_(B.b_len(B.ev("src_mac")), 6),
                          B.not_(B.and_(B.eq_(B.b_len(B.ev("ip")), 4), B.eq_(B.ev("ip"), B.bytes_lit([255, 255, 255, 255]))))),
                   [B.act_emit("wire_tx", frame=eth_tx(B.b_slice(B.var("mac"), 0, 6), B.b_slice(B.ev("src_mac"), 0, 6), B.ev("pkt"), B.ev("vlan_tci")))],
                   ["L2.ARP", "L2.VLAN"]),
            B.rule("ARP.LEARN_FREE", "FREE", "REACHABLE", "arp.learn",
                   valid_learn,
                   [B.act_set("ip", B.b_slice(B.ev("ip"), 0, 4)),
                    B.act_set("mac", B.b_slice(B.ev("mac"), 0, 6)),
                    B.act_set("retries", 0),
                    B.act_arm("ttl_timer", 60000)],
                   ["L2.ARP"]),
            B.rule("ARP.LEARN_IGNORE_FREE", "FREE", "FREE", "arp.learn",
                   B.not_(valid_learn), [], ["L2.ARP"]),
            B.rule("ARP.LEARN_PEND_FLUSH", "PENDING", "REACHABLE", "arp.learn",
                   B.and_(valid_learn, B.gt_(B.b_len(B.var("pending_pkt")), 0)),
                   [B.act_set("mac", B.b_slice(B.ev("mac"), 0, 6)),
                    B.act_cancel("retry_timer"),
                    B.act_arm("ttl_timer", 60000),
                    B.act_emit("wire_tx",
                               frame=eth_tx(B.b_slice(B.var("mac"), 0, 6), B.b_slice(B.var("src_mac"), 0, 6), B.var("pending_pkt"), B.var("vlan_tci"))),
                    B.act_set("pending_pkt", B.bytes_lit([])),
                    B.act_set("retries", 0),
                    B.act_set("vlan_tci", 0)],
                   ["L2.ARP"]),
            B.rule("ARP.LEARN_PEND_EMPTY", "PENDING", "REACHABLE", "arp.learn",
                   B.and_(valid_learn, B.eq_(B.b_len(B.var("pending_pkt")), 0)),
                   [B.act_set("mac", B.b_slice(B.ev("mac"), 0, 6)),
                    B.act_cancel("retry_timer"),
                    B.act_arm("ttl_timer", 60000),
                    B.act_set("retries", 0),
                    B.act_set("vlan_tci", 0)],
                   ["L2.ARP"]),
            B.rule("ARP.LEARN_IGNORE_PEND", "PENDING", "PENDING", "arp.learn",
                   B.not_(valid_learn), [], ["L2.ARP"]),
            B.rule("ARP.LEARN_REFRESH", "REACHABLE", "REACHABLE", "arp.learn",
                   valid_learn,
                   [B.act_set("mac", B.b_slice(B.ev("mac"), 0, 6)),
                    B.act_arm("ttl_timer", 60000)],
                   ["L2.ARP"]),
            B.rule("ARP.LEARN_IGNORE_REACH", "REACHABLE", "REACHABLE", "arp.learn",
                   B.not_(valid_learn), [], ["L2.ARP"]),
            B.rule("ARP.RETRY", "PENDING", "PENDING", "arp.retry_tmr", B.lt_(B.var("retries"), 4),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)),
                    B.act_arm("retry_timer", 250),
                    B.act_emit("wire_tx", frame=arp_req(B.b_slice(B.var("src_mac"), 0, 6), B.b_slice(B.var("src_ip"), 0, 4), B.b_slice(B.var("ip"), 0, 4), B.var("vlan_tci")))],
                   ["L2.ARP"]),
            B.rule("ARP.RETRY_FAIL", "PENDING", "FREE", "arp.retry_tmr", B.ge_(B.var("retries"), 4),
                   [B.act_set("ip", B.bytes_lit([])), B.act_set("pending_pkt", B.bytes_lit([])), B.act_set("retries", 0), B.act_set("vlan_tci", 0)],
                   ["L2.ARP"]),
            B.rule("ARP.RETRY_NOOP_FREE", "FREE", "FREE", "arp.retry_tmr", True, [], ["L2.ARP"]),
            B.rule("ARP.RETRY_NOOP_REACH", "REACHABLE", "REACHABLE", "arp.retry_tmr", True, [], ["L2.ARP"]),
            B.rule("ARP.TTL_EXP", "REACHABLE", "FREE", "arp.ttl_tmr", True,
                   [B.act_set("ip", B.bytes_lit([])), B.act_set("mac", B.bytes_lit([])), B.act_set("vlan_tci", 0)],
                   ["L2.ARP"]),
            B.rule("ARP.TTL_NOOP_FREE", "FREE", "FREE", "arp.ttl_tmr", True, [], ["L2.ARP"]),
            B.rule("ARP.TTL_NOOP_PEND", "PENDING", "PENDING", "arp.ttl_tmr", True, [], ["L2.ARP"]),
            B.rule("ARP.CLR_PEND", "PENDING", "FREE", "arp.clear", True,
                   [B.act_cancel("retry_timer"), B.act_set("ip", B.bytes_lit([])), B.act_set("pending_pkt", B.bytes_lit([])), B.act_set("retries", 0), B.act_set("vlan_tci", 0)],
                   ["L2.ARP"]),
            B.rule("ARP.CLR_REACH", "REACHABLE", "FREE", "arp.clear", True,
                   [B.act_cancel("ttl_timer"), B.act_set("ip", B.bytes_lit([])), B.act_set("mac", B.bytes_lit([])), B.act_set("vlan_tci", 0)],
                   ["L2.ARP"]),
        ],
        "invariants": [
            B.inv("ARP.LEN_IP", B.le_(B.b_len(B.var("ip")), 4), ["L2.ARP"]),
            B.inv("ARP.LEN_MAC", B.le_(B.b_len(B.var("mac")), 6), ["L2.ARP"]),
            B.inv("ARP.LEN_PKT", B.le_(B.b_len(B.var("pending_pkt")), 1500), ["L2.ARP"]),
            B.inv("ARP.RETRIES", B.and_(B.ge_(B.var("retries"), 0), B.le_(B.var("retries"), 4)), ["L2.ARP"]),
            B.inv("ARP.VLAN", B.and_(B.ge_(B.var("vlan_tci"), 0), B.le_(B.var("vlan_tci"), 65535)), ["L2.VLAN"]),
        ],
    }


def build_ipv4_reass(B):
    reqs = {"L3.REASS": {"source": "spec/stack/l3-ipv4-icmp.md", "interpretation": "RFC 791/815/1858 multi-fragment reassembly (up to 6528 B, 3 OOO holding slots)"}}
    ev_fields = {
        "src_ip": "bytes", "dst_ip": "bytes", "ip_id": "int", "proto": "int",
        "frag_off": "int", "mf": "bool", "hdr": "bytes", "payload": "bytes",
    }
    reset_acts = [
        B.act_cancel("reass_timer"),
        B.act_set("src_ip", B.bytes_lit([])),
        B.act_set("dst_ip", B.bytes_lit([])),
        B.act_set("ip_id", 0),
        B.act_set("proto", 0),
        B.act_set("o0", -1),
        B.act_set("o1", -1),
        B.act_set("o2", -1),
        B.act_set("has_last", False),
        B.act_set("total_len", 0),
        B.act_set("_hit", False),
        B.act_set("hdr", B.bytes_lit([])),
        B.act_set("buf", B.bytes_lit([])),
        B.act_set("s0", B.bytes_lit([])),
        B.act_set("s1", B.bytes_lit([])),
        B.act_set("s2", B.bytes_lit([])),
    ]

    foff = B.ev("frag_off")
    pay = B.b_slice(B.ev("payload"), 0, 1500)
    plen = B.b_len(pay)
    fend = B.add_(foff, plen)
    align_ok = B.or_(B.not_(B.ev("mf")), B.eq_(plen, B.u16_align8_floor(plen)))
    valid_frag = B.and_(
        B.ge_(plen, 1), B.le_(plen, 1500),
        B.ge_(foff, 0), B.le_(fend, 6528), align_ok,
    )

    blen = B.b_len(B.var("buf"))
    ov_buf = B.and_(B.gt_(blen, 0), B.lt_(foff, blen))
    l0, l1, l2 = B.b_len(B.var("s0")), B.b_len(B.var("s1")), B.b_len(B.var("s2"))
    o0, o1, o2 = B.var("o0"), B.var("o1"), B.var("o2")
    ov0 = B.and_(B.ge_(o0, 0), B.gt_(l0, 0), B.lt_(foff, B.add_(o0, l0)), B.lt_(o0, fend))
    ov1 = B.and_(B.ge_(o1, 0), B.gt_(l1, 0), B.lt_(foff, B.add_(o1, l1)), B.lt_(o1, fend))
    ov2 = B.and_(B.ge_(o2, 0), B.gt_(l2, 0), B.lt_(foff, B.add_(o2, l2)), B.lt_(o2, fend))
    ov_any = B.or_(ov_buf, ov0, ov1, ov2)

    ingest_acts = [
        B.act_set("hdr", B.ite_(B.eq_(foff, 0), B.b_slice(B.ev("hdr"), 0, 60), B.var("hdr"))),
        B.act_set("has_last", B.or_(B.var("has_last"), B.not_(B.ev("mf")))),
        B.act_set("total_len", B.ite_(B.not_(B.ev("mf")), B.min_(6528, fend), B.var("total_len"))),
        B.act_set("buf", B.ite_(B.eq_(foff, B.b_len(B.var("buf"))),
                                B.b_slice(B.b_concat(B.var("buf"), pay), 0, 6528),
                                B.var("buf"))),
        B.act_set("s0", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.lt_(B.var("o0"), 0)),
                               pay, B.var("s0"))),
        B.act_set("o0", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.lt_(B.var("o0"), 0)),
                               foff, B.var("o0"))),
        B.act_set("s1", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.ne_(B.var("o0"), foff), B.lt_(B.var("o1"), 0)),
                               pay, B.var("s1"))),
        B.act_set("o1", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.ne_(B.var("o0"), foff), B.lt_(B.var("o1"), 0)),
                               foff, B.var("o1"))),
        B.act_set("s2", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.ne_(B.var("o0"), foff), B.ne_(B.var("o1"), foff), B.lt_(B.var("o2"), 0)),
                               pay, B.var("s2"))),
        B.act_set("o2", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.ne_(B.var("o0"), foff), B.ne_(B.var("o1"), foff), B.lt_(B.var("o2"), 0)),
                               foff, B.var("o2"))),
    ]
    for _ in range(3):
        for idx in (0, 1, 2):
            ingest_acts.extend([
                B.act_set("_hit", B.eq_(B.var(f"o{idx}"), B.b_len(B.var("buf")))),
                B.act_set("buf", B.ite_(B.var("_hit"), B.b_slice(B.b_concat(B.var("buf"), B.var(f"s{idx}")), 0, 6528), B.var("buf"))),
                B.act_set(f"s{idx}", B.ite_(B.var("_hit"), B.bytes_lit([]), B.var(f"s{idx}"))),
                B.act_set(f"o{idx}", B.ite_(B.var("_hit"), -1, B.var(f"o{idx}"))),
            ])
    ingest_acts.append(
        B.act_emit("reass_check", src_ip=B.var("src_ip"), dst_ip=B.var("dst_ip"),
                   ip_id=B.var("ip_id"), proto=B.var("proto"))
    )

    done_cond = B.and_(
        B.var("has_last"),
        B.gt_(B.var("total_len"), 0),
        B.eq_(B.b_len(B.var("buf")), B.var("total_len")),
    )

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "ipv4-reass",
        "scope": {"terminal_states": [], "excluded": ["Datagrams > 6528 bytes or > 3 simultaneous non-contiguous OOO holes"]},
        "states": ["IDLE", "COLLECTING"],
        "initial_state": "IDLE",
        "requirements": reqs,
        "variables": {
            "src_ip": {"type": "bytes", "initial": []},
            "dst_ip": {"type": "bytes", "initial": []},
            "ip_id": {"type": "int", "initial": 0},
            "proto": {"type": "int", "initial": 0},
            "o0": {"type": "int", "initial": -1},
            "o1": {"type": "int", "initial": -1},
            "o2": {"type": "int", "initial": -1},
            "has_last": {"type": "bool", "initial": False},
            "total_len": {"type": "int", "initial": 0},
            "_hit": {"type": "bool", "initial": False},
            "hdr": {"type": "bytes", "initial": []},
            "buf": {"type": "bytes", "initial": []},
            "s0": {"type": "bytes", "initial": []},
            "s1": {"type": "bytes", "initial": []},
            "s2": {"type": "bytes", "initial": []},
        },
        "events": {
            "reass.frag": {"origin": "network", "fields": ev_fields},
            "reass.check": {"origin": "network", "fields": {}},
            "reass.tmr": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "reass_check": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "ip_id": "int", "proto": "int"}},
            "reassembled": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes", "orig_hdr": "bytes"}},
            "reass_tmo": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "orig_prefix": "bytes"}},
        },
        "timers": {"reass_timer": {"event": "reass.tmr"}},
        "transitions": [
            B.rule("REASS.START", "IDLE", "COLLECTING", "reass.frag",
                   B.and_(B.eq_(B.b_len(B.ev("src_ip")), 4), B.eq_(B.b_len(B.ev("dst_ip")), 4), valid_frag),
                   [B.act_set("src_ip", B.b_slice(B.ev("src_ip"), 0, 4)),
                    B.act_set("dst_ip", B.b_slice(B.ev("dst_ip"), 0, 4)),
                    B.act_set("ip_id", B.ev("ip_id")),
                    B.act_set("proto", B.ev("proto")),
                    B.act_set("hdr", B.ite_(B.eq_(foff, 0), B.b_slice(B.ev("hdr"), 0, 60), B.bytes_lit([]))),
                    B.act_set("buf", B.ite_(B.eq_(foff, 0), pay, B.bytes_lit([]))),
                    B.act_set("s0", B.ite_(B.gt_(foff, 0), pay, B.bytes_lit([]))),
                    B.act_set("o0", B.ite_(B.gt_(foff, 0), foff, -1)),
                    B.act_set("s1", B.bytes_lit([])),
                    B.act_set("o1", -1),
                    B.act_set("s2", B.bytes_lit([])),
                    B.act_set("o2", -1),
                    B.act_set("has_last", B.not_(B.ev("mf"))),
                    B.act_set("total_len", B.ite_(B.not_(B.ev("mf")), B.min_(6528, fend), 0)),
                    B.act_arm("reass_timer", 5000)],
                   ["L3.REASS"]),
            B.rule("REASS.START_DROP", "IDLE", "IDLE", "reass.frag",
                   B.not_(B.and_(B.eq_(B.b_len(B.ev("src_ip")), 4), B.eq_(B.b_len(B.ev("dst_ip")), 4), valid_frag)),
                   [], ["L3.REASS"]),
            B.rule("REASS.OVERLAP_DROP", "COLLECTING", "IDLE", "reass.frag",
                   B.and_(valid_frag, ov_any),
                   reset_acts,
                   ["L3.REASS"]),
            B.rule("REASS.FRAG_INGEST", "COLLECTING", "COLLECTING", "reass.frag",
                   B.and_(valid_frag, B.not_(ov_any)),
                   ingest_acts,
                   ["L3.REASS"]),
            B.rule("REASS.BAD_FRAG", "COLLECTING", "COLLECTING", "reass.frag",
                   B.not_(valid_frag), [], ["L3.REASS"]),
            B.rule("REASS.CHECK_COMPLETE", "COLLECTING", "IDLE", "reass.check",
                   done_cond,
                   [B.act_emit("reassembled",
                               src_ip=B.var("src_ip"), dst_ip=B.var("dst_ip"),
                               proto=B.var("proto"), payload=B.b_slice(B.var("buf"), 0, 6528), orig_hdr=B.var("hdr")),
                    *reset_acts],
                   ["L3.REASS"]),
            B.rule("REASS.CHECK_MORE", "COLLECTING", "COLLECTING", "reass.check",
                   B.not_(done_cond), [], ["L3.REASS"]),
            B.rule("REASS.CHECK_IDLE", "IDLE", "IDLE", "reass.check", True, [], ["L3.REASS"]),
            B.rule("REASS.TIMEOUT_NOTIFY", "COLLECTING", "IDLE", "reass.tmr",
                   B.gt_(B.b_len(B.var("buf")), 0),
                   [B.act_emit("reass_tmo", src_ip=B.var("src_ip"), dst_ip=B.var("dst_ip"),
                               orig_prefix=B.b_concat(B.var("hdr"), B.b_slice(B.var("buf"), 0, 8))),
                    *reset_acts],
                   ["L3.REASS"]),
            B.rule("REASS.TIMEOUT_SILENT", "COLLECTING", "IDLE", "reass.tmr",
                   B.not_(B.gt_(B.b_len(B.var("buf")), 0)), reset_acts, ["L3.REASS"]),
            B.rule("REASS.TMO_IDLE", "IDLE", "IDLE", "reass.tmr", True, [], ["L3.REASS"]),
        ],
        "invariants": [
            B.inv("REASS.LEN_IP", B.and_(B.le_(B.b_len(B.var("src_ip")), 4), B.le_(B.b_len(B.var("dst_ip")), 4)), ["L3.REASS"]),
            B.inv("REASS.LEN_F", B.and_(
                B.le_(B.b_len(B.var("buf")), 6528), B.le_(B.b_len(B.var("s0")), 1500),
                B.le_(B.b_len(B.var("s1")), 1500), B.le_(B.b_len(B.var("s2")), 1500),
                B.le_(B.b_len(B.var("hdr")), 60),
            ), ["L3.REASS"]),
            B.inv("REASS.OFFS", B.and_(
                B.ge_(B.var("o0"), -1), B.ge_(B.var("o1"), -1), B.ge_(B.var("o2"), -1),
                B.ge_(B.var("total_len"), 0), B.le_(B.var("total_len"), 6528),
            ), ["L3.REASS"]),
        ],
    }


def build_eth_ipv4_icmp(B):
    reqs = {
        "L2.ETH": {"source": "spec/stack/l2-arp-netif.md", "interpretation": "Ethernet/ARP RX & netif dispatch"},
        "L2.VLAN": {"source": "spec/stack/l2-arp-netif.md", "interpretation": "IEEE 802.1Q VLAN tagging"},
        "L3.IP4": {"source": "spec/stack/l3-ipv4-icmp.md", "interpretation": "RFC 791/792 IPv4/ICMP/Frag"},
        "L3.RAW": {"source": "spec/stack/l2-arp-netif.md", "interpretation": "Raw IPv4 RX/TX"},
    }
    f = B.ev("frame")
    flen = B.b_len(f)
    vlan_tci = B.ite_(B.gt_(B.var("vlan_id"), 0), B.add_(B.mul_(B.var("vlan_pcp"), 8192), B.var("vlan_id")), 0)
    is_vlan_tag = B.and_(B.ge_(flen, 18), B.eq_(B.u16be(f, 12), 0x8100))
    rx_vid = B.add_(B.mul_(_u8_low_nibble(B, B.u8(f, 14)), 256), B.u8(f, 15))
    bcast_ip = B.bytes_lit([255, 255, 255, 255])
    zero_ip = B.bytes_lit([0, 0, 0, 0])
    all_hosts_mcast = B.bytes_lit([224, 0, 0, 1])
    bcast_mac = B.bytes_lit([255, 255, 255, 255, 255, 255])

    is_mcast = lambda ip: B.and_(B.ge_(B.u8(ip, 0), 224), B.le_(B.u8(ip, 0), 239))
    is_mcast_joined = lambda ip: B.or_(
        B.eq_(ip, all_hosts_mcast),
        B.and_(B.eq_(B.var("mc0_on"), 1), B.eq_(ip, B.var("mc0_ip"))),
        B.and_(B.eq_(B.var("mc1_on"), 1), B.eq_(ip, B.var("mc1_ip"))),
        B.and_(B.eq_(B.var("mc2_on"), 1), B.eq_(ip, B.var("mc2_ip"))),
        B.and_(B.eq_(B.var("mc3_on"), 1), B.eq_(ip, B.var("mc3_ip"))),
    )
    mcast_eth_frame = lambda dst_ip_e, ip_pkt_e: B.b_concat(
        B.bytes_lit([1, 0, 94]),
        B.pack8(B.ite_(B.ge_(B.u8(dst_ip_e, 1), 128), B.sub_(B.u8(dst_ip_e, 1), 128), B.u8(dst_ip_e, 1))),
        B.b_slice(dst_ip_e, 2, 2),
        B.b_slice(B.var("local_mac"), 0, 6),
        _vlan_hdr(B, vlan_tci),
        B.bytes_lit([0x08, 0x00]),
        ip_pkt_e,
    )

    def compute_next_hop(dst):
        fallback = B.ite_(
            B.or_(B.eq_(B.var("_nh_dst"), bcast_ip), B.eq_(B.var("gateway"), zero_ip),
                  _same_subnet_sh(B, B.var("_nh_dst"), B.var("local_ip"), [B.var(f"nm_sh{i}") for i in range(4)])),
            B.b_slice(B.var("_nh_dst"), 0, 4),
            B.b_slice(B.var("gateway"), 0, 4),
        )
        acts = [
            B.act_set("_nh_dst", B.b_slice(dst, 0, 4)),
            B.act_set("_nh_best_p", -1),
            B.act_set("_nh_ip", fallback),
        ]
        for k in range(4):
            acts.append(B.act_set("_nh_hit", B.ite_(
                B.and_(B.ne_(B.var("_nh_dst"), bcast_ip), B.ge_(B.var(f"rt{k}_plen"), 0),
                       B.gt_(B.var(f"rt{k}_plen"), B.var("_nh_best_p")),
                       _same_subnet_sh(B, B.var("_nh_dst"), B.var(f"rt{k}_net"), [B.var(f"rt{k}_sh{i}") for i in range(4)])),
                1, 0,
            )))
            acts.append(B.act_set("_nh_ip", B.ite_(
                B.eq_(B.var("_nh_hit"), 1),
                B.ite_(B.eq_(B.var(f"rt{k}_gw"), zero_ip),
                       B.b_slice(B.var("_nh_dst"), 0, 4), B.b_slice(B.var(f"rt{k}_gw"), 0, 4)),
                B.b_slice(B.var("_nh_ip"), 0, 4),
            )))
            acts.append(B.act_set("_nh_best_p", B.ite_(
                B.eq_(B.var("_nh_hit"), 1), B.var(f"rt{k}_plen"), B.var("_nh_best_p"),
            )))
        return acts

    def emit_arp_send_nh(src_expr, pkt_expr):
        return B.act_emit("arp_send", ip=B.b_slice(B.var("_nh_ip"), 0, 4),
                          src_mac=B.b_slice(B.var("local_mac"), 0, 6), src_ip=src_expr, pkt=pkt_expr,
                          vlan_tci=vlan_tci)

    def emit_ip_or_bcast(src_expr, dst_expr, pkt_expr):
        return [*compute_next_hop(dst_expr), emit_arp_send_nh(src_expr, pkt_expr)]

    # UDP & TCP checks (shared helpers)
    udp_ulen = lambda p: _udp_ulen(B, p)
    udp_valid = lambda sip, dip, p: _udp_valid(B, sip, dip, p, require_csum=False)
    tcp_valid = lambda sip, dip, p: _tcp_valid(B, sip, dip, p)
    scan_tcp_opts_buf = lambda buf, base_off_expr, tot_end_expr: _scan_tcp_opts_buf(B, buf, base_off_expr, tot_end_expr)
    emit_tcp_rx_at = lambda buf, sip, dip: _emit_tcp_rx_at(B, buf, sip, dip)

    # TX IPv4 + up to 3-fragment MTU split
    tx_src = B.ite_(B.and_(B.eq_(B.b_len(B.ev("src_ip")), 4), B.ne_(B.ev("src_ip"), zero_ip)),
                   B.b_slice(B.ev("src_ip"), 0, 4), B.b_slice(B.var("local_ip"), 0, 4))
    tx_dst = B.b_slice(B.ev("dst_ip"), 0, 4)
    tx_pay = B.ev("payload")
    tx_plen = B.b_len(tx_pay)
    u1_units = _u16_div8(B, B.sub_(B.var("mtu"), 20))
    tx_max_pay = B.mul_(8, u1_units)
    tx_fit = B.le_(B.add_(20, tx_plen), B.var("mtu"))
    tx_pkt_single = _ipv4_build_pkt(B, tx_src, tx_dst, B.var("ip_id"), 0, B.ev("proto"), tx_pay, ttl=B.var("tx_ttl"))

    # 2 or 3 fragments
    frag1_pkt = _ipv4_build_pkt(B, tx_src, tx_dst, B.var("ip_id"), 0x2000, B.ev("proto"),
                                B.b_slice(tx_pay, 0, tx_max_pay), ttl=B.var("tx_ttl"))
    rem_after_1 = B.sub_(tx_plen, tx_max_pay)
    need_frag3 = B.gt_(rem_after_1, tx_max_pay)
    frag2_flags = B.ite_(need_frag3, B.add_(0x2000, u1_units), u1_units)
    frag2_len = B.min_(tx_max_pay, rem_after_1)
    frag2_pkt = _ipv4_build_pkt(B, tx_src, tx_dst, B.var("ip_id"), frag2_flags, B.ev("proto"),
                                B.b_slice(tx_pay, tx_max_pay, frag2_len), ttl=B.var("tx_ttl"))
    off2_bytes = B.mul_(tx_max_pay, 2)
    u2_units = B.mul_(2, u1_units)
    frag3_pkt = _ipv4_build_pkt(B, tx_src, tx_dst, B.var("ip_id"), u2_units, B.ev("proto"),
                                B.b_slice(tx_pay, off2_bytes, B.sub_(tx_plen, off2_bytes)), ttl=B.var("tx_ttl"))

    # ICMP Echo reply on reassembly
    reass_icmp_reply = _ipv4_build_pkt(B, B.b_slice(B.ev("dst_ip"), 0, 4), B.b_slice(B.ev("src_ip"), 0, 4), B.var("ip_id"), 0, 1,
                                       _icmp_echo_reply(B, B.ev("payload")))

    et_off = 12
    ipb = 14
    ethtype = B.u16be(f, et_off)
    arp_op = B.u16be(f, ipb + 6)
    arp_sha = B.b_slice(f, ipb + 8, 6)
    arp_spa = B.b_slice(f, ipb + 14, 4)
    arp_tpa = B.b_slice(f, ipb + 24, 4)
    is_arp = B.and_(
        B.ge_(flen, ipb + 28), B.eq_(ethtype, 0x0806),
        B.eq_(B.u16be(f, ipb), 1), B.eq_(B.u16be(f, ipb + 2), 0x0800),
        B.eq_(B.u8(f, ipb + 4), 6), B.eq_(B.u8(f, ipb + 5), 4),
    )
    ip_ihl = _u8_low_nibble(B, B.u8(f, ipb))
    ip_hlen = B.mul_(ip_ihl, 4)
    ip_tot = B.u16be(f, ipb + 2)
    ip_proto = B.u8(f, ipb + 9)
    ip_src = B.b_slice(f, ipb + 12, 4)
    ip_dst = B.b_slice(f, ipb + 16, 4)
    ip_f6 = B.u8(f, ipb + 6)
    ip_fo_hi = B.sub_(ip_f6, B.mul_(32, B.b_at(B.pack16be(B.mul_(ip_f6, 8)), 0)))
    ip_mf = _u8_has_bit(B, ip_f6, 32)
    ip_frag_off = B.mul_(B.add_(B.mul_(ip_fo_hi, 256), B.u8(f, ipb + 7)), 8)
    is_frag = B.or_(ip_mf, B.gt_(ip_frag_off, 0))
    ip_valid_common = B.and_(
        B.ge_(flen, ipb + 20),
        B.eq_(ethtype, 0x0800),
        B.eq_(B.u8_hi_nibble(B.u8(f, ipb)), 4),
        B.ge_(ip_hlen, 20), B.le_(ip_hlen, 60),
        B.ge_(ip_tot, ip_hlen), B.le_(ip_tot, B.sub_(flen, ipb)),
        B.eq_(B.csum16(B.b_slice(f, ipb, ip_hlen)), 0),
        B.or_(
            B.eq_(ip_dst, B.var("local_ip")),
            B.eq_(ip_dst, bcast_ip),
            B.eq_(B.var("local_ip"), zero_ip),
            is_mcast_joined(ip_dst),
        ),
    )
    ip_pay = B.b_slice(f, B.add_(ipb, ip_hlen), B.sub_(ip_tot, ip_hlen))
    ip_prefix = B.b_slice(f, ipb, B.min_(ip_tot, B.add_(ip_hlen, 8)))
    icmp_base = B.and_(ip_valid_common, B.not_(is_frag), B.eq_(ip_proto, 1), B.ge_(B.b_len(ip_pay), 8), B.eq_(B.csum16(ip_pay), 0))
    icmp_echo_ok = B.and_(icmp_base, B.eq_(B.u8(ip_pay, 0), 8), B.eq_(B.u8(ip_pay, 1), 0))
    nh_mtu = B.u16be(ip_pay, 6)
    clamped_nh = B.ite_(B.ge_(nh_mtu, 576), B.min_(1500, nh_mtu), 576)
    icmp_ptb_ok = B.and_(icmp_base, B.ge_(B.b_len(ip_pay), 36), B.eq_(B.u8(ip_pay, 0), 3), B.eq_(B.u8(ip_pay, 1), 4))
    redir_gw = B.b_slice(ip_pay, 4, 4)
    redir_dst = B.b_slice(ip_pay, 24, 4)
    icmp_redir_ok = B.and_(
        icmp_base, B.ge_(B.b_len(ip_pay), 36),
        B.le_(B.add_(4, 4), B.b_len(ip_pay)),
        B.le_(B.add_(24, 4), B.b_len(ip_pay)),
        B.eq_(B.u8(ip_pay, 0), 5),
        B.or_(B.eq_(B.u8(ip_pay, 1), 0), B.eq_(B.u8(ip_pay, 1), 1)),
        B.or_(B.eq_(ip_src, B.var("gateway")), B.eq_(B.var("gateway"), zero_ip)),
        B.eq_(B.u8_hi_nibble(B.u8(ip_pay, 8)), 4),
        B.ne_(redir_gw, zero_ip), B.ne_(redir_dst, zero_ip), B.not_(is_mcast(redir_dst)),
    )
    icmp_rx_reply = _ipv4_build_pkt(B, B.b_slice(ip_dst, 0, 4), ip_src, B.var("ip_id"), 0, 1, _icmp_echo_reply(B, ip_pay))
    raw_on = B.eq_(B.var("raw_enabled"), 1)
    raw_bad_icmp = B.and_(raw_on, B.ge_(B.b_len(ip_pay), 8), B.eq_(B.csum16(ip_pay), 0))
    rx_untagged_rules = [
        B.rule("ETH.RX_ARP_REQ_ME", "READY", "READY", "net.rx_untagged",
               B.and_(is_arp, B.eq_(arp_op, 1), B.ne_(B.var("local_ip"), zero_ip), B.eq_(arp_tpa, B.var("local_ip"))),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_emit("arp_learn", ip=arp_spa, mac=arp_sha),
                B.act_emit("arp_obs", op=arp_op, spa=arp_spa, tpa=arp_tpa, sha=arp_sha),
                B.act_emit("wire_tx", frame=_arp_frame(B, 2, B.var("local_mac"), B.var("local_ip"), arp_sha, arp_spa, arp_sha, vlan_tci=vlan_tci))],
               ["L2.ETH"]),
        B.rule("ETH.RX_ARP_REQ_OTHER", "READY", "READY", "net.rx_untagged",
               B.and_(is_arp, B.eq_(arp_op, 1), B.not_(B.and_(B.ne_(B.var("local_ip"), zero_ip), B.eq_(arp_tpa, B.var("local_ip"))))),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_emit("arp_learn", ip=arp_spa, mac=arp_sha),
                B.act_emit("arp_obs", op=arp_op, spa=arp_spa, tpa=arp_tpa, sha=arp_sha)],
               ["L2.ETH"]),
        B.rule("ETH.RX_ARP_REP", "READY", "READY", "net.rx_untagged",
               B.and_(is_arp, B.eq_(arp_op, 2)),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_emit("arp_learn", ip=arp_spa, mac=arp_sha),
                B.act_emit("arp_obs", op=arp_op, spa=arp_spa, tpa=arp_tpa, sha=arp_sha)],
               ["L2.ETH"]),
        B.rule("ETH.RX_IPV6", "READY", "READY", "net.rx_untagged",
               B.and_(B.eq_(ethtype, 0x86DD), B.ge_(flen, ipb + 40)),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_emit("ipv6_rx", frame=f)],
               ["L2.ETH"]),
        B.rule("ETH.RX_IP_FRAG", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, is_frag),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_emit("frag_in", src_ip=ip_src, dst_ip=ip_dst, ip_id=B.u16be(f, ipb + 4),
                           proto=ip_proto, frag_off=ip_frag_off, mf=ip_mf,
                           hdr=B.b_slice(f, ipb, ip_hlen), payload=ip_pay)],
               ["L3.IP4"]),
        B.rule("ETH.RX_ICMP_ECHO", "READY", "READY", "net.rx_untagged",
               B.and_(icmp_echo_ok, B.not_(raw_on)),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_set("ip_id", B.ite_(B.ge_(B.var("ip_id"), 65535), 1, B.add_(B.var("ip_id"), 1))),
                *emit_ip_or_bcast(ip_dst, ip_src, icmp_rx_reply)],
               ["L3.IP4"]),
        B.rule("ETH.RX_ICMP_ECHO_RAW", "READY", "READY", "net.rx_untagged",
               B.and_(icmp_echo_ok, raw_on),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_set("ip_id", B.ite_(B.ge_(B.var("ip_id"), 65535), 1, B.add_(B.var("ip_id"), 1))),
                B.act_emit("raw_rx", src_ip=ip_src, dst_ip=ip_dst, proto=ip_proto, data=ip_pay,
                           ip_pkt=B.b_slice(f, ipb, ip_tot)),
                *emit_ip_or_bcast(ip_dst, ip_src, icmp_rx_reply)],
               ["L3.IP4", "L3.RAW"]),
        B.rule("ETH.RX_ICMP_FRAG_NEEDED", "READY", "READY", "net.rx_untagged",
               icmp_ptb_ok,
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_set("mtu", B.min_(B.var("mtu"), clamped_nh))],
               ["L3.IP4"]),
        B.rule("ETH.RX_ICMP_REDIRECT", "READY", "READY", "net.rx_untagged",
               icmp_redir_ok,
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                *[x for k in range(4) for x in (
                    B.act_set(f"rt{k}_net", B.ite_(B.eq_(B.var("rt_next"), k), redir_dst, B.var(f"rt{k}_net"))),
                    B.act_set(f"rt{k}_mask", B.ite_(B.eq_(B.var("rt_next"), k), bcast_ip, B.var(f"rt{k}_mask"))),
                    B.act_set(f"rt{k}_gw", B.ite_(B.eq_(B.var("rt_next"), k), redir_gw, B.var(f"rt{k}_gw"))),
                    B.act_set(f"rt{k}_plen", B.ite_(B.eq_(B.var("rt_next"), k), 32, B.var(f"rt{k}_plen"))),
                    *[B.act_set(f"rt{k}_sh{i}", B.ite_(B.eq_(B.var("rt_next"), k), 256, B.var(f"rt{k}_sh{i}"))) for i in range(4)],
                )],
                B.act_set("rt_next", B.ite_(B.ge_(B.var("rt_next"), 3), 0, B.add_(B.var("rt_next"), 1)))],
               ["L3.IP4"]),
        B.rule("ETH.RX_IGMP", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag), B.eq_(ip_proto, 2),
                      B.ge_(B.b_len(ip_pay), 8), B.eq_(B.csum16(ip_pay), 0)),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_emit("igmp_rx", msg_type=B.u8(ip_pay, 0), max_resp_ds=B.u8(ip_pay, 1),
                           group_ip=B.b_slice(ip_pay, 4, 4))],
               ["L3.IP4"]),
        B.rule("ETH.RX_UDP", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag), B.eq_(ip_proto, 17),
                      udp_valid(ip_src, ip_dst, ip_pay), B.not_(raw_on)),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_emit("udp_rx", src_ip=ip_src, dst_ip=ip_dst,
                           src_port=B.u16be(ip_pay, 0), dst_port=B.u16be(ip_pay, 2),
                           data=B.b_slice(ip_pay, 8, B.sub_(udp_ulen(ip_pay), 8)),
                           orig_prefix=ip_prefix)],
               ["L3.IP4"]),
        B.rule("ETH.RX_UDP_RAW", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag), B.eq_(ip_proto, 17),
                      udp_valid(ip_src, ip_dst, ip_pay), raw_on),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_emit("raw_rx", src_ip=ip_src, dst_ip=ip_dst, proto=ip_proto, data=ip_pay,
                           ip_pkt=B.b_slice(f, ipb, ip_tot)),
                B.act_emit("udp_rx", src_ip=ip_src, dst_ip=ip_dst,
                           src_port=B.u16be(ip_pay, 0), dst_port=B.u16be(ip_pay, 2),
                           data=B.b_slice(ip_pay, 8, B.sub_(udp_ulen(ip_pay), 8)),
                           orig_prefix=ip_prefix)],
               ["L3.IP4", "L3.RAW"]),
        B.rule("ETH.RX_TCP", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag), B.eq_(ip_proto, 6), tcp_valid(ip_src, ip_dst, ip_pay)),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                *scan_tcp_opts_buf(f, B.add_(ipb, ip_hlen), B.add_(ipb, ip_tot)),
                emit_tcp_rx_at(f, ip_src, ip_dst)],
               ["L3.IP4"]),
        B.rule("ETH.RX_DROP_NONIP_ARP", "READY", "READY", "net.rx_untagged",
               B.and_(B.not_(B.and_(is_arp, B.or_(B.eq_(arp_op, 1), B.eq_(arp_op, 2)))),
                      B.not_(B.and_(B.eq_(ethtype, 0x86DD), B.ge_(flen, ipb + 40))),
                      B.not_(ip_valid_common)),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1))],
               ["L2.ETH"]),
        B.rule("ETH.RX_DROP_BAD_ICMP", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag), B.eq_(ip_proto, 1),
                      B.not_(B.or_(icmp_echo_ok, icmp_ptb_ok, icmp_redir_ok)),
                      B.not_(raw_bad_icmp)),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1))],
               ["L3.IP4"]),
        B.rule("ETH.RX_BAD_ICMP_RAW", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag), B.eq_(ip_proto, 1),
                      B.not_(B.or_(icmp_echo_ok, icmp_ptb_ok, icmp_redir_ok)),
                      raw_bad_icmp),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_emit("raw_rx", src_ip=ip_src, dst_ip=ip_dst, proto=ip_proto, data=ip_pay,
                           ip_pkt=B.b_slice(f, ipb, ip_tot))],
               ["L3.IP4", "L3.RAW"]),
        B.rule("ETH.RX_DROP_BAD_IGMP", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag), B.eq_(ip_proto, 2),
                      B.not_(B.and_(B.ge_(B.b_len(ip_pay), 8), B.eq_(B.csum16(ip_pay), 0)))),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1))],
               ["L3.IP4"]),
        B.rule("ETH.RX_DROP_BAD_UDP", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag), B.eq_(ip_proto, 17), B.not_(udp_valid(ip_src, ip_dst, ip_pay))),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1))],
               ["L3.IP4"]),
        B.rule("ETH.RX_DROP_BAD_TCP", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag), B.eq_(ip_proto, 6), B.not_(tcp_valid(ip_src, ip_dst, ip_pay))),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1))],
               ["L3.IP4"]),
        B.rule("ETH.RX_DROP_OTHER_PROTO", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag),
                      B.ne_(ip_proto, 1), B.ne_(ip_proto, 2), B.ne_(ip_proto, 17), B.ne_(ip_proto, 6),
                      B.not_(raw_on)),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1))],
               ["L3.IP4"]),
        B.rule("ETH.RX_OTHER_PROTO_RAW", "READY", "READY", "net.rx_untagged",
               B.and_(ip_valid_common, B.not_(is_frag),
                      B.ne_(ip_proto, 1), B.ne_(ip_proto, 2), B.ne_(ip_proto, 17), B.ne_(ip_proto, 6),
                      raw_on),
               [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1)),
                B.act_emit("raw_rx", src_ip=ip_src, dst_ip=ip_dst, proto=ip_proto, data=ip_pay,
                           ip_pkt=B.b_slice(f, ipb, ip_tot))],
               ["L3.IP4", "L3.RAW"]),
    ]

    # Unreachable & RST builders
    unreach_pkt = _ipv4_build_pkt(B, B.b_slice(B.ev("dst_ip"), 0, 4), B.b_slice(B.ev("src_ip"), 0, 4), B.var("ip_id"), 0, 1,
                                  _icmp_port_unreach(B, B.ev("orig_prefix")))
    tmo_pkt = _ipv4_build_pkt(B, B.b_slice(B.ev("dst_ip"), 0, 4), B.b_slice(B.ev("src_ip"), 0, 4), B.var("ip_id"), 0, 1,
                              _icmp_time_exceeded(B, B.ev("orig_prefix")))
    rst_seq = B.ite_(B.ev("is_ack"), B.ev("ack"), B.seq_lit(0))
    rst_ack = B.ite_(B.ev("is_ack"), B.seq_lit(0), B.seq_add_(B.ev("seq"), B.max_(1, B.ev("seg_len"))))
    rst_flags = B.ite_(B.ev("is_ack"), 4, 20)
    rst_seg = _tcp_build_seg(B, B.b_slice(B.ev("dst_ip"), 0, 4), B.b_slice(B.ev("src_ip"), 0, 4),
                             B.ev("dst_port"), B.ev("src_port"), rst_seq, rst_ack, rst_flags, 0, None, B.bytes_lit([]))
    rst_pkt = _ipv4_build_pkt(B, B.b_slice(B.ev("dst_ip"), 0, 4), B.b_slice(B.ev("src_ip"), 0, 4), B.var("ip_id"), 0, 6, rst_seg)

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "eth-ipv4-icmp",
        "scope": {"terminal_states": [], "excluded": ["IPv6"]},
        "states": ["READY"],
        "initial_state": "READY",
        "requirements": reqs,
        "variables": {
            "local_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "netmask": {"type": "bytes", "initial": [255, 255, 255, 0]},
            "gateway": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "local_mac": {"type": "bytes", "initial": [2, 0, 0, 0, 0, 1]},
            "dns_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "mtu": {"type": "int", "initial": 1500},
            "tx_ttl": {"type": "int", "initial": 64},
            "ip_id": {"type": "int", "initial": 1},
            "rx_frames": {"type": "int", "initial": 0},
            "vlan_id": {"type": "int", "initial": 0},
            "vlan_pcp": {"type": "int", "initial": 0},
            "raw_enabled": {"type": "int", "initial": 0},
            "nm_sh0": {"type": "int", "initial": 256},
            "nm_sh1": {"type": "int", "initial": 256},
            "nm_sh2": {"type": "int", "initial": 256},
            "nm_sh3": {"type": "int", "initial": 0},
            **{f"rt{k}_sh{i}": {"type": "int", "initial": 0} for k in range(4) for i in range(4)},
            "rt_next": {"type": "int", "initial": 0},
            "rt0_plen": {"type": "int", "initial": -1},
            "rt1_plen": {"type": "int", "initial": -1},
            "rt2_plen": {"type": "int", "initial": -1},
            "rt3_plen": {"type": "int", "initial": -1},
            "rt0_net": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt0_mask": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt0_gw": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt1_net": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt1_mask": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt1_gw": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt2_net": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt2_mask": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt2_gw": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt3_net": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt3_mask": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "rt3_gw": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "mc0_on": {"type": "int", "initial": 0},
            "mc1_on": {"type": "int", "initial": 0},
            "mc2_on": {"type": "int", "initial": 0},
            "mc3_on": {"type": "int", "initial": 0},
            "mc0_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "mc1_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "mc2_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "mc3_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "_to_off": {"type": "int", "initial": 20},
            "_to_base": {"type": "int", "initial": 0},
            "_to_end": {"type": "int", "initial": 0},
            "_to_fl": {"type": "int", "initial": 0},
            "_to_tot": {"type": "int", "initial": 0},
            "_to_k": {"type": "int", "initial": 0},
            "_to_l": {"type": "int", "initial": 0},
            "_to_mss": {"type": "int", "initial": 0},
            "_to_ws": {"type": "int", "initial": -1},
            "_to_sack_ok": {"type": "int", "initial": 0},
            "_to_has_sack": {"type": "int", "initial": 0},
            "_to_sack_cnt": {"type": "int", "initial": 0},
            "_to_sack_l": {"type": "seq32", "initial": 0},
            "_to_sack_r": {"type": "seq32", "initial": 0},
            "_to_sack2_l": {"type": "seq32", "initial": 0},
            "_to_sack2_r": {"type": "seq32", "initial": 0},
            "_to_sack3_l": {"type": "seq32", "initial": 0},
            "_to_sack3_r": {"type": "seq32", "initial": 0},
            "_to_has_ts": {"type": "int", "initial": 0},
            "_to_tsval": {"type": "int", "initial": 0},
            "_to_tsecr": {"type": "int", "initial": 0},
            "_nh_best_p": {"type": "int", "initial": -1},
            "_nh_hit": {"type": "int", "initial": 0},
            "_nh_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "_nh_dst": {"type": "bytes", "initial": [0, 0, 0, 0]},
        },
        "events": {
            "cfg.init_if": {"origin": "application", "fields": {"ip": "bytes", "mask": "bytes", "gw": "bytes", "mac": "bytes", "mtu": "int"}},
            "cfg.set_ip": {"origin": "application", "fields": {"ip": "bytes", "mask": "bytes", "gw": "bytes", "dns_ip": "bytes"}},
            "cfg.add_route": {"origin": "application", "fields": {"net": "bytes", "mask": "bytes", "gw": "bytes", "plen": "int"}},
            "cfg.mcast_set": {"origin": "application", "fields": {"slot": "int", "active": "int", "group_ip": "bytes"}},
            "cfg.send_garp": {"origin": "application", "fields": {}},
            "cfg.set_vlan": {"origin": "application", "fields": {"vlan_id": "int", "pcp": "int"}},
            "cfg.set_raw": {"origin": "application", "fields": {"enabled": "int"}},
            "cfg.set_ttl": {"origin": "application", "fields": {"ttl": "int"}},
            "net.rx_frame": {"origin": "network", "fields": {"frame": "bytes"}},
            "net.rx_untagged": {"origin": "network", "fields": {"frame": "bytes"}},
            "l3.reassembled": {"origin": "network", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes", "orig_hdr": "bytes"}},
            "l3.tx_ip": {"origin": "application", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes"}},
            "l3.send_icmp_unreach": {"origin": "application", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "orig_prefix": "bytes"}},
            "l3.send_icmp_tmo": {"origin": "application", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "orig_prefix": "bytes"}},
            "l3.send_tcp_rst": {"origin": "application", "fields": {
                "src_ip": "bytes", "dst_ip": "bytes", "src_port": "int", "dst_port": "int",
                "seq": "seq32", "ack": "seq32", "is_ack": "bool", "seg_len": "int",
            }},
        },
        "messages": {
            "wire_tx": {"fields": {"frame": "bytes"}},
            "eth_rx_clean": {"fields": {"frame": "bytes"}},
            "ipv6_rx": {"fields": {"frame": "bytes"}},
            "arp_learn": {"fields": {"ip": "bytes", "mac": "bytes"}},
            "arp_obs": {"fields": {"op": "int", "spa": "bytes", "tpa": "bytes", "sha": "bytes"}},
            "arp_send": {"fields": {"ip": "bytes", "src_mac": "bytes", "src_ip": "bytes", "pkt": "bytes", "vlan_tci": "int"}},
            "frag_in": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "ip_id": "int", "proto": "int", "frag_off": "int", "mf": "bool", "hdr": "bytes", "payload": "bytes"}},
            "igmp_rx": {"fields": {"msg_type": "int", "max_resp_ds": "int", "group_ip": "bytes"}},
            "udp_rx": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "src_port": "int", "dst_port": "int", "data": "bytes", "orig_prefix": "bytes"}},
            "raw_rx": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "data": "bytes", "ip_pkt": "bytes"}},
            "tcp_rx": {"fields": {
                "src_ip": "bytes", "dst_ip": "bytes", "src_port": "int", "dst_port": "int",
                "seq": "seq32", "ack": "seq32",
                "is_fin": "bool", "is_syn": "bool", "is_rst": "bool", "is_psh": "bool", "is_ack": "bool",
                "wnd": "int", "mss": "int", "ws": "int", "sack_ok": "bool",
                "has_sack": "bool", "sack_cnt": "int",
                "sack_l": "seq32", "sack_r": "seq32",
                "sack2_l": "seq32", "sack2_r": "seq32",
                "sack3_l": "seq32", "sack3_r": "seq32",
                "has_ts": "bool", "ts_val": "int", "ts_ecr": "int", "data": "bytes",
            }},
        },
        "timers": {},
        "transitions": [
            B.rule("ETH.INIT_IF", "READY", "READY", "cfg.init_if",
                   B.and_(B.eq_(B.b_len(B.ev("ip")), 4), B.eq_(B.b_len(B.ev("mask")), 4),
                          B.eq_(B.b_len(B.ev("gw")), 4), B.eq_(B.b_len(B.ev("mac")), 6),
                          B.ge_(B.ev("mtu"), 256), B.le_(B.ev("mtu"), 1500)),
                   [B.act_set("local_ip", B.b_slice(B.ev("ip"), 0, 4)),
                    B.act_set("netmask", B.b_slice(B.ev("mask"), 0, 4)),
                    *[B.act_set(f"nm_sh{i}", _mask_octet_sh(B, B.u8(B.var("netmask"), i))) for i in range(4)],
                    B.act_set("gateway", B.b_slice(B.ev("gw"), 0, 4)),
                    B.act_set("local_mac", B.b_slice(B.ev("mac"), 0, 6)),
                    B.act_set("mtu", B.ev("mtu"))],
                   ["L2.ETH"]),
            B.rule("ETH.SET_IP", "READY", "READY", "cfg.set_ip",
                   B.and_(B.eq_(B.b_len(B.ev("ip")), 4), B.eq_(B.b_len(B.ev("mask")), 4),
                          B.eq_(B.b_len(B.ev("gw")), 4), B.eq_(B.b_len(B.ev("dns_ip")), 4)),
                   [B.act_set("local_ip", B.b_slice(B.ev("ip"), 0, 4)),
                    B.act_set("netmask", B.b_slice(B.ev("mask"), 0, 4)),
                    *[B.act_set(f"nm_sh{i}", _mask_octet_sh(B, B.u8(B.var("netmask"), i))) for i in range(4)],
                    B.act_set("gateway", B.b_slice(B.ev("gw"), 0, 4)),
                    B.act_set("dns_ip", B.b_slice(B.ev("dns_ip"), 0, 4))],
                   ["L2.ETH"]),
            B.rule("ETH.ADD_ROUTE", "READY", "READY", "cfg.add_route",
                   B.and_(B.eq_(B.b_len(B.ev("net")), 4), B.eq_(B.b_len(B.ev("mask")), 4),
                          B.eq_(B.b_len(B.ev("gw")), 4), B.ge_(B.ev("plen"), 0), B.le_(B.ev("plen"), 32)),
                   [*[x for k in range(4) for x in (
                       B.act_set(f"rt{k}_net", B.ite_(B.eq_(B.var("rt_next"), k), B.b_slice(B.ev("net"), 0, 4), B.var(f"rt{k}_net"))),
                       B.act_set(f"rt{k}_mask", B.ite_(B.eq_(B.var("rt_next"), k), B.b_slice(B.ev("mask"), 0, 4), B.var(f"rt{k}_mask"))),
                       B.act_set(f"rt{k}_gw", B.ite_(B.eq_(B.var("rt_next"), k), B.b_slice(B.ev("gw"), 0, 4), B.var(f"rt{k}_gw"))),
                       B.act_set(f"rt{k}_plen", B.ite_(B.eq_(B.var("rt_next"), k), B.ev("plen"), B.var(f"rt{k}_plen"))),
                       *[B.act_set(f"rt{k}_sh{i}", B.ite_(B.eq_(B.var("rt_next"), k), _mask_octet_sh(B, B.u8(B.ev("mask"), i)), B.var(f"rt{k}_sh{i}"))) for i in range(4)],
                   )],
                    B.act_set("rt_next", B.ite_(B.ge_(B.var("rt_next"), 3), 0, B.add_(B.var("rt_next"), 1)))],
                   ["L3.IP4"]),
            B.rule("ETH.MCAST_SET", "READY", "READY", "cfg.mcast_set",
                   B.and_(B.ge_(B.ev("slot"), 0), B.le_(B.ev("slot"), 3), B.eq_(B.b_len(B.ev("group_ip")), 4)),
                   [x for k in range(4) for x in (
                       B.act_set(f"mc{k}_on", B.ite_(B.eq_(B.ev("slot"), k), B.ite_(B.ne_(B.ev("active"), 0), 1, 0), B.var(f"mc{k}_on"))),
                       B.act_set(f"mc{k}_ip", B.ite_(B.eq_(B.ev("slot"), k), B.b_slice(B.ev("group_ip"), 0, 4), B.var(f"mc{k}_ip"))),
                   )],
                   ["L3.IP4"]),
            B.rule("ETH.SET_VLAN_OK", "READY", "READY", "cfg.set_vlan",
                   B.and_(B.ge_(B.ev("vlan_id"), 0), B.le_(B.ev("vlan_id"), 4094),
                          B.ge_(B.ev("pcp"), 0), B.le_(B.ev("pcp"), 7)),
                   [B.act_set("vlan_id", B.ev("vlan_id")), B.act_set("vlan_pcp", B.ev("pcp"))],
                   ["L2.VLAN"]),
            B.rule("ETH.SET_VLAN_NOP", "READY", "READY", "cfg.set_vlan",
                   B.not_(B.and_(B.ge_(B.ev("vlan_id"), 0), B.le_(B.ev("vlan_id"), 4094),
                                 B.ge_(B.ev("pcp"), 0), B.le_(B.ev("pcp"), 7))),
                   [], ["L2.VLAN"]),
            B.rule("ETH.SET_RAW", "READY", "READY", "cfg.set_raw", True,
                   [B.act_set("raw_enabled", B.ite_(B.ne_(B.ev("enabled"), 0), 1, 0))],
                   ["L3.RAW"]),
            B.rule("ETH.SET_TTL_OK", "READY", "READY", "cfg.set_ttl",
                   B.and_(B.ge_(B.ev("ttl"), 1), B.le_(B.ev("ttl"), 255)),
                   [B.act_set("tx_ttl", B.ev("ttl"))],
                   ["L3.IP4"]),
            B.rule("ETH.SET_TTL_NOP", "READY", "READY", "cfg.set_ttl",
                   B.not_(B.and_(B.ge_(B.ev("ttl"), 1), B.le_(B.ev("ttl"), 255))),
                   [], ["L3.IP4"]),
            B.rule("ETH.SEND_GARP", "READY", "READY", "cfg.send_garp",
                   B.ne_(B.var("local_ip"), zero_ip),
                   [B.act_emit("wire_tx", frame=_arp_frame(B, 1, B.var("local_mac"), B.var("local_ip"),
                                                           B.bytes_lit([0] * 6), B.var("local_ip"), bcast_mac, vlan_tci=vlan_tci))],
                   ["L2.ETH", "L2.VLAN"]),
            B.rule("ETH.SEND_GARP_NOOP", "READY", "READY", "cfg.send_garp",
                   B.eq_(B.var("local_ip"), zero_ip), [], ["L2.ETH"]),
            B.rule("ETH.RX_VLAN_PASS", "READY", "READY", "net.rx_frame",
                   B.and_(B.eq_(B.var("vlan_id"), 0), B.not_(is_vlan_tag)),
                   [B.act_emit("eth_rx_clean", frame=f)],
                   ["L2.ETH", "L2.VLAN"]),
            B.rule("ETH.RX_DROP_TAG_WHEN_UNTAGGED", "READY", "READY", "net.rx_frame",
                   B.and_(B.eq_(B.var("vlan_id"), 0), is_vlan_tag),
                   [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1))],
                   ["L2.VLAN"]),
            B.rule("ETH.RX_VLAN_STRIP", "READY", "READY", "net.rx_frame",
                   B.and_(B.gt_(B.var("vlan_id"), 0), is_vlan_tag, B.eq_(rx_vid, B.var("vlan_id"))),
                   [B.act_emit("eth_rx_clean", frame=B.b_concat(B.b_slice(f, 0, 12), B.b_slice(f, 16, B.sub_(flen, 16))))],
                   ["L2.VLAN"]),
            B.rule("ETH.RX_DROP_BAD_VLAN", "READY", "READY", "net.rx_frame",
                   B.and_(B.gt_(B.var("vlan_id"), 0), B.not_(B.and_(is_vlan_tag, B.eq_(rx_vid, B.var("vlan_id"))))),
                   [B.act_set("rx_frames", B.add_(B.var("rx_frames"), 1))],
                   ["L2.VLAN"]),
            *rx_untagged_rules,
            B.rule("ETH.REASS_ICMP", "READY", "READY", "l3.reassembled",
                   B.and_(B.eq_(B.ev("proto"), 1), B.ge_(B.b_len(B.ev("payload")), 8),
                          B.eq_(B.u8(B.ev("payload"), 0), 8), B.eq_(B.u8(B.ev("payload"), 1), 0),
                          B.eq_(B.csum16(B.ev("payload")), 0)),
                   [B.act_set("ip_id", B.ite_(B.ge_(B.var("ip_id"), 65535), 1, B.add_(B.var("ip_id"), 1))),
                    *emit_ip_or_bcast(B.ev("dst_ip"), B.ev("src_ip"), reass_icmp_reply)],
                   ["L3.IP4"]),
            B.rule("ETH.REASS_UDP", "READY", "READY", "l3.reassembled",
                   B.and_(B.eq_(B.ev("proto"), 17), udp_valid(B.ev("src_ip"), B.ev("dst_ip"), B.ev("payload"))),
                   [B.act_emit("udp_rx", src_ip=B.ev("src_ip"), dst_ip=B.ev("dst_ip"),
                               src_port=B.u16be(B.ev("payload"), 0), dst_port=B.u16be(B.ev("payload"), 2),
                               data=B.b_slice(B.ev("payload"), 8, B.sub_(udp_ulen(B.ev("payload")), 8)),
                               orig_prefix=B.b_concat(B.ev("orig_hdr"), B.b_slice(B.ev("payload"), 0, 8)))],
                   ["L3.IP4"]),
            B.rule("ETH.REASS_TCP", "READY", "READY", "l3.reassembled",
                   B.and_(B.eq_(B.ev("proto"), 6), tcp_valid(B.ev("src_ip"), B.ev("dst_ip"), B.ev("payload"))),
                   [*scan_tcp_opts_buf(B.ev("payload"), 0, B.b_len(B.ev("payload"))),
                    emit_tcp_rx_at(B.ev("payload"), B.ev("src_ip"), B.ev("dst_ip"))],
                   ["L3.IP4"]),
            B.rule("ETH.TX_MCAST_SINGLE", "READY", "READY", "l3.tx_ip",
                   B.and_(B.eq_(B.b_len(B.ev("dst_ip")), 4), is_mcast(tx_dst), tx_fit),
                   [B.act_set("ip_id", B.ite_(B.ge_(B.var("ip_id"), 65535), 1, B.add_(B.var("ip_id"), 1))),
                    B.act_emit("wire_tx", frame=mcast_eth_frame(tx_dst, tx_pkt_single))],
                   ["L3.IP4"]),
            B.rule("ETH.TX_MCAST_DROP", "READY", "READY", "l3.tx_ip",
                   B.and_(B.eq_(B.b_len(B.ev("dst_ip")), 4), is_mcast(tx_dst), B.not_(tx_fit)),
                   [], ["L3.IP4"]),
            B.rule("ETH.TX_SINGLE", "READY", "READY", "l3.tx_ip",
                   B.and_(B.eq_(B.b_len(B.ev("dst_ip")), 4), B.not_(is_mcast(tx_dst)), tx_fit),
                   [B.act_set("ip_id", B.ite_(B.ge_(B.var("ip_id"), 65535), 1, B.add_(B.var("ip_id"), 1))),
                    *emit_ip_or_bcast(tx_src, tx_dst, tx_pkt_single)],
                   ["L3.IP4"]),
            B.rule("ETH.TX_FRAG2", "READY", "READY", "l3.tx_ip",
                   B.and_(B.eq_(B.b_len(B.ev("dst_ip")), 4), B.not_(is_mcast(tx_dst)), B.not_(tx_fit), B.not_(need_frag3)),
                   [B.act_set("ip_id", B.ite_(B.ge_(B.var("ip_id"), 65535), 1, B.add_(B.var("ip_id"), 1))),
                    *compute_next_hop(tx_dst),
                    emit_arp_send_nh(tx_src, frag1_pkt),
                    emit_arp_send_nh(tx_src, frag2_pkt)],
                   ["L3.IP4"]),
            B.rule("ETH.TX_FRAG3", "READY", "READY", "l3.tx_ip",
                   B.and_(B.eq_(B.b_len(B.ev("dst_ip")), 4), B.not_(is_mcast(tx_dst)), B.not_(tx_fit), need_frag3),
                   [B.act_set("ip_id", B.ite_(B.ge_(B.var("ip_id"), 65535), 1, B.add_(B.var("ip_id"), 1))),
                    *compute_next_hop(tx_dst),
                    emit_arp_send_nh(tx_src, frag1_pkt),
                    emit_arp_send_nh(tx_src, frag2_pkt),
                    emit_arp_send_nh(tx_src, frag3_pkt)],
                   ["L3.IP4"]),
            B.rule("ETH.TX_ICMP_UNREACH", "READY", "READY", "l3.send_icmp_unreach", True,
                   [B.act_set("ip_id", B.ite_(B.ge_(B.var("ip_id"), 65535), 1, B.add_(B.var("ip_id"), 1))),
                    *emit_ip_or_bcast(B.b_slice(B.ev("dst_ip"), 0, 4), B.b_slice(B.ev("src_ip"), 0, 4), unreach_pkt)],
                   ["L3.IP4"]),
            B.rule("ETH.TX_ICMP_TMO", "READY", "READY", "l3.send_icmp_tmo", True,
                   [B.act_set("ip_id", B.ite_(B.ge_(B.var("ip_id"), 65535), 1, B.add_(B.var("ip_id"), 1))),
                    *emit_ip_or_bcast(B.b_slice(B.ev("dst_ip"), 0, 4), B.b_slice(B.ev("src_ip"), 0, 4), tmo_pkt)],
                   ["L3.IP4"]),
            B.rule("ETH.TX_TCP_RST", "READY", "READY", "l3.send_tcp_rst", True,
                   [B.act_set("ip_id", B.ite_(B.ge_(B.var("ip_id"), 65535), 1, B.add_(B.var("ip_id"), 1))),
                    *emit_ip_or_bcast(B.b_slice(B.ev("dst_ip"), 0, 4), B.b_slice(B.ev("src_ip"), 0, 4), rst_pkt)],
                   ["L3.IP4"]),
        ],
        "invariants": [
            B.inv("ETH.LEN_IP", B.and_(B.eq_(B.b_len(B.var("local_ip")), 4), B.eq_(B.b_len(B.var("netmask")), 4),
                                       B.eq_(B.b_len(B.var("gateway")), 4), B.eq_(B.b_len(B.var("local_mac")), 6),
                                       B.eq_(B.b_len(B.var("dns_ip")), 4)), ["L2.ETH"]),
            B.inv("ETH.LEN_RT_MC", B.and_(
                *[B.eq_(B.b_len(B.var(f"rt{k}_{f}")), 4) for k in range(4) for f in ("net", "mask", "gw")],
                *[B.eq_(B.b_len(B.var(f"mc{k}_ip")), 4) for k in range(4)],
                B.le_(B.b_len(B.var("_nh_ip")), 4), B.le_(B.b_len(B.var("_nh_dst")), 4),
                B.ge_(B.var("rt_next"), 0), B.le_(B.var("rt_next"), 3),
                *[B.and_(B.ge_(B.var(f"rt{k}_plen"), -1), B.le_(B.var(f"rt{k}_plen"), 32)) for k in range(4)],
            ), ["L3.IP4"]),
            B.inv("ETH.MTU", B.and_(B.ge_(B.var("mtu"), 256), B.le_(B.var("mtu"), 1500),
                                    B.ge_(B.var("tx_ttl"), 1), B.le_(B.var("tx_ttl"), 255)), ["L3.IP4"]),
            B.inv("ETH.IPID", B.and_(B.ge_(B.var("ip_id"), 1), B.le_(B.var("ip_id"), 65535)), ["L3.IP4"]),
            B.inv("ETH.RXCNT", B.ge_(B.var("rx_frames"), 0), ["L2.ETH"]),
            B.inv("ETH.VLAN_RAW", B.and_(
                B.ge_(B.var("vlan_id"), 0), B.le_(B.var("vlan_id"), 4094),
                B.ge_(B.var("vlan_pcp"), 0), B.le_(B.var("vlan_pcp"), 7),
                B.ge_(B.var("raw_enabled"), 0), B.le_(B.var("raw_enabled"), 1),
            ), ["L2.VLAN", "L3.RAW"]),
        ],
    }


def build_udp_endpoint(B):
    reqs = {"L4.UDP": {"source": "spec/stack/l4-udp-tcp.md", "interpretation": "RFC 768/8200 dual-stack UDP"}}
    zero4 = B.bytes_lit([0] * 4)
    zero16 = B.bytes_lit([0] * 16)
    is_valid_ip = lambda ip: B.or_(B.eq_(B.b_len(ip), 4), B.eq_(B.b_len(ip), 16))
    ip_pair_match = lambda a, b: B.and_(is_valid_ip(a), B.eq_(B.b_len(a), B.b_len(b)))
    use_src_bind = lambda s: B.ite_(
        B.and_(B.ne_(s, zero4), B.ne_(s, zero16)),
        B.b_slice(s, 0, 16),
        B.ite_(B.eq_(B.b_len(B.var("local_ip")), B.b_len(s)), B.b_slice(B.var("local_ip"), 0, 16), B.b_slice(s, 0, 16)),
    )
    tx_to = lambda sip, dip, dp: _udp_build_pkt(B, sip, dip, B.var("local_port"), dp, B.ev("data"))
    close_acts = [
        B.act_set("local_ip", B.bytes_lit([])),
        B.act_set("remote_ip", B.bytes_lit([])),
        B.act_set("local_port", 0),
        B.act_set("remote_port", 0),
        B.act_set("v6only", 0),
    ]
    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "udp-endpoint",
        "scope": {"terminal_states": [], "excluded": ["multicast join"]},
        "states": ["UNBOUND", "BOUND", "CONNECTED"],
        "initial_state": "UNBOUND",
        "requirements": reqs,
        "variables": {
            "local_ip": {"type": "bytes", "initial": []},
            "remote_ip": {"type": "bytes", "initial": []},
            "local_port": {"type": "int", "initial": 0},
            "remote_port": {"type": "int", "initial": 0},
            "v6only": {"type": "int", "initial": 0},
        },
        "events": {
            "app.bind": {"origin": "application", "fields": {"local_ip": "bytes", "local_port": "int"}},
            "app.connect": {"origin": "application", "fields": {"remote_ip": "bytes", "remote_port": "int"}},
            "app.sendto": {"origin": "application", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "dst_port": "int", "data": "bytes"}},
            "app.send": {"origin": "application", "fields": {"src_ip": "bytes", "data": "bytes"}},
            "app.setopt": {"origin": "application", "fields": {"opt_id": "int", "opt_val": "int"}},
            "app.close": {"origin": "application", "fields": {}},
            "udp.rx": {"origin": "network", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "src_port": "int", "dst_port": "int", "data": "bytes"}},
        },
        "messages": {
            "tx_ip": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes"}},
            "app_rx": {"fields": {"src_ip": "bytes", "src_port": "int", "dst_port": "int", "data": "bytes"}},
        },
        "timers": {},
        "transitions": [
            B.rule("UDP.BIND", "UNBOUND", "BOUND", "app.bind",
                   B.and_(B.or_(B.eq_(B.b_len(B.ev("local_ip")), 0), is_valid_ip(B.ev("local_ip"))),
                          B.ge_(B.ev("local_port"), 1), B.le_(B.ev("local_port"), 65535)),
                   [B.act_set("local_ip", B.b_slice(B.ev("local_ip"), 0, 16)), B.act_set("local_port", B.ev("local_port"))], ["L4.UDP"]),
            B.rule("UDP.CONN_UNBOUND", "UNBOUND", "CONNECTED", "app.connect",
                   B.and_(is_valid_ip(B.ev("remote_ip")), B.ge_(B.ev("remote_port"), 1), B.le_(B.ev("remote_port"), 65535)),
                   [B.act_set("local_port", 49152), B.act_set("remote_ip", B.b_slice(B.ev("remote_ip"), 0, 16)),
                    B.act_set("remote_port", B.ev("remote_port"))], ["L4.UDP"]),
            B.rule("UDP.CONN_BOUND", "BOUND", "CONNECTED", "app.connect",
                   B.and_(is_valid_ip(B.ev("remote_ip")), B.ge_(B.ev("remote_port"), 1), B.le_(B.ev("remote_port"), 65535)),
                   [B.act_set("remote_ip", B.b_slice(B.ev("remote_ip"), 0, 16)), B.act_set("remote_port", B.ev("remote_port"))], ["L4.UDP"]),
            B.rule("UDP.SENDTO_BOUND", "BOUND", "BOUND", "app.sendto",
                   B.and_(ip_pair_match(B.ev("src_ip"), B.ev("dst_ip")), B.ge_(B.ev("dst_port"), 1)),
                   [B.act_emit("tx_ip", src_ip=use_src_bind(B.ev("src_ip")), dst_ip=B.b_slice(B.ev("dst_ip"), 0, 16),
                               proto=17, payload=tx_to(use_src_bind(B.ev("src_ip")), B.b_slice(B.ev("dst_ip"), 0, 16), B.ev("dst_port")))],
                   ["L4.UDP"]),
            B.rule("UDP.SENDTO_CONN", "CONNECTED", "CONNECTED", "app.sendto",
                   B.and_(ip_pair_match(B.ev("src_ip"), B.ev("dst_ip")), B.ge_(B.ev("dst_port"), 1)),
                   [B.act_emit("tx_ip", src_ip=use_src_bind(B.ev("src_ip")), dst_ip=B.b_slice(B.ev("dst_ip"), 0, 16),
                               proto=17, payload=tx_to(use_src_bind(B.ev("src_ip")), B.b_slice(B.ev("dst_ip"), 0, 16), B.ev("dst_port")))],
                   ["L4.UDP"]),
            B.rule("UDP.SEND_CONN", "CONNECTED", "CONNECTED", "app.send",
                   ip_pair_match(B.ev("src_ip"), B.var("remote_ip")),
                   [B.act_emit("tx_ip", src_ip=use_src_bind(B.ev("src_ip")), dst_ip=B.var("remote_ip"),
                               proto=17, payload=tx_to(use_src_bind(B.ev("src_ip")), B.var("remote_ip"), B.var("remote_port")))],
                   ["L4.UDP"]),
            B.rule("UDP.RX_BOUND", "BOUND", "BOUND", "udp.rx", True,
                   [B.act_emit("app_rx", src_ip=B.ev("src_ip"), src_port=B.ev("src_port"), dst_port=B.ev("dst_port"), data=B.ev("data"))],
                   ["L4.UDP"]),
            B.rule("UDP.RX_CONN", "CONNECTED", "CONNECTED", "udp.rx", True,
                   [B.act_emit("app_rx", src_ip=B.ev("src_ip"), src_port=B.ev("src_port"), dst_port=B.ev("dst_port"), data=B.ev("data"))],
                   ["L4.UDP"]),
            B.rule("UDP.CLOSE_B", "BOUND", "UNBOUND", "app.close", True, close_acts, ["L4.UDP"]),
            B.rule("UDP.CLOSE_C", "CONNECTED", "UNBOUND", "app.close", True, close_acts, ["L4.UDP"]),
            *[B.rule(f"UDP.SETOPT_{st}", st, st, "app.setopt", True,
                     [B.act_set("v6only", B.ite_(B.eq_(B.ev("opt_id"), 4),
                                                   B.ite_(B.ne_(B.ev("opt_val"), 0), 1, 0),
                                                   B.var("v6only")))],
                     ["L4.UDP"])
              for st in ("UNBOUND", "BOUND", "CONNECTED")],
        ],
        "invariants": [
            B.inv("UDP.IPS", B.and_(B.le_(B.b_len(B.var("local_ip")), 16), B.le_(B.b_len(B.var("remote_ip")), 16)), ["L4.UDP"]),
            B.inv("UDP.PORTS", B.and_(B.ge_(B.var("local_port"), 0), B.le_(B.var("local_port"), 65535),
                                      B.ge_(B.var("remote_port"), 0), B.le_(B.var("remote_port"), 65535),
                                      B.ge_(B.var("v6only"), 0), B.le_(B.var("v6only"), 1)), ["L4.UDP"]),
        ],
    }


def build_tcp_connection(B):
    reqs = {
        "L4.TCP": {
            "source": "spec/stack/l4-udp-tcp.md",
            "interpretation": "RFC 9293/6298/5681/6582/7323/2018 11-state TCP",
        }
    }
    states = [
        "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED",
        "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT",
    ]
    seg_fields = {
        "src_ip": "bytes", "dst_ip": "bytes", "src_port": "int", "dst_port": "int",
        "seq": "seq32", "ack": "seq32",
        "is_fin": "bool", "is_syn": "bool", "is_rst": "bool", "is_psh": "bool", "is_ack": "bool",
        "wnd": "int", "mss": "int", "ws": "int", "sack_ok": "bool",
        "has_sack": "bool", "sack_cnt": "int",
        "sack_l": "seq32", "sack_r": "seq32",
        "sack2_l": "seq32", "sack2_r": "seq32",
        "sack3_l": "seq32", "sack3_r": "seq32",
        "has_ts": "bool", "ts_val": "int", "ts_ecr": "int", "data": "bytes",
    }

    def u32_div2(x):
        p = B.pack32be(x)
        return B.add_(
            B.mul_(B.b_at(p, 0), 8388608),
            B.mul_(B.b_at(p, 1), 32768),
            B.mul_(B.b_at(p, 2), 128),
            B.u8_div2(B.b_at(p, 3)),
        )

    def scale_up(w, sh):
        return B.min_(
            262144,
            B.ite_(
                B.eq_(sh, 0), w,
                B.ite_(B.eq_(sh, 1), B.mul_(w, 2),
                B.ite_(B.eq_(sh, 2), B.mul_(w, 4),
                B.ite_(B.eq_(sh, 3), B.mul_(w, 8),
                B.ite_(B.eq_(sh, 4), B.mul_(w, 16),
                B.ite_(B.eq_(sh, 5), B.mul_(w, 32),
                B.ite_(B.eq_(sh, 6), B.mul_(w, 64),
                B.ite_(B.eq_(sh, 7), B.mul_(w, 128),
                B.ite_(B.eq_(sh, 8), B.mul_(w, 256), B.mul_(w, 512))))))))),
            ),
        )

    def adv_wnd(rcv_w, ws_en):
        return B.ite_(ws_en, B.u16_div2(B.u16_div2(rcv_w)), rcv_w)

    ts_opt_expr = B.ite_(
        B.var("ts_enabled"),
        B.b_concat(B.bytes_lit([1, 1, 8, 10]), B.pack32be(B.var("ts_clock")), B.pack32be(B.var("ts_recent"))),
        B.bytes_lit([]),
    )
    sack_b1 = B.b_concat(B.pack_seq32be(B.var("ooo_seq")), B.pack_seq32be(B.seq_add_(B.var("ooo_seq"), B.b_len(B.var("ooo_buf")))))
    sack_b2 = B.b_concat(B.pack_seq32be(B.var("ooo2_seq")), B.pack_seq32be(B.seq_add_(B.var("ooo2_seq"), B.b_len(B.var("ooo2_buf")))))
    sack_b3 = B.b_concat(B.pack_seq32be(B.var("ooo3_seq")), B.pack_seq32be(B.seq_add_(B.var("ooo3_seq"), B.b_len(B.var("ooo3_buf")))))
    sack_opt_expr = B.ite_(
        B.and_(B.var("sack_ok"), B.var("ooo_valid")),
        B.ite_(
            B.var("ooo3_valid"),
            B.b_concat(B.bytes_lit([1, 1, 5, 26]), sack_b1, sack_b2, sack_b3),
            B.ite_(
                B.var("ooo2_valid"),
                B.b_concat(B.bytes_lit([1, 1, 5, 18]), sack_b1, sack_b2),
                B.b_concat(B.bytes_lit([1, 1, 5, 10]), sack_b1),
            ),
        ),
        B.bytes_lit([]),
    )
    syn_mss_ev = B.ite_(B.eq_(B.b_len(B.var("local_ip")), 16), 1440, 1460)
    syn_full_opts = B.b_concat(
        B.bytes_lit([2, 4]),
        B.pack16be(syn_mss_ev),
        B.bytes_lit([1, 3, 3, 2, 4, 2, 8, 10]),
        B.pack32be(B.var("ts_clock")),
        B.bytes_lit([0, 0, 0, 0]),
    )
    synack_dyn_opts = B.b_concat(
        B.b_concat(B.bytes_lit([2, 4]), B.pack16be(B.var("mss"))),
        B.ite_(B.var("ws_enabled"), B.bytes_lit([1, 3, 3, 2]), B.bytes_lit([])),
        B.ite_(
            B.var("sack_ok"),
            B.ite_(
                B.var("ts_enabled"),
                B.b_concat(B.bytes_lit([4, 2, 8, 10]), B.pack32be(B.var("ts_clock")), B.pack32be(B.var("ts_recent"))),
                B.bytes_lit([4, 2, 1, 1]),
            ),
            ts_opt_expr,
        ),
    )

    def tx_seg_opts(seq_e, ack_e, flags_e, wnd_e, opts_e, payload):
        seg = _tcp_build_seg_opts(
            B, B.var("local_ip"), B.var("remote_ip"), B.var("local_port"), B.var("remote_port"),
            seq_e, ack_e, flags_e, wnd_e, opts_e, payload,
        )
        return B.act_emit("tx_ip", src_ip=B.var("local_ip"), dst_ip=B.var("remote_ip"), proto=6, payload=seg)

    def tx_seg(seq_e, ack_e, flags_e, wnd_e, mss_opt, payload):
        if mss_opt is not None:
            opts_e = B.b_concat(B.bytes_lit([2, 4]), B.pack16be(mss_opt))
            wire_w = wnd_e
        else:
            opts_e = ts_opt_expr
            wire_w = adv_wnd(wnd_e, B.var("ws_enabled"))
        return tx_seg_opts(seq_e, ack_e, flags_e, wire_w, opts_e, payload)

    seg_mss = B.ite_(
        B.eq_(B.b_len(B.var("local_ip")), 16),
        B.ite_(B.var("ts_enabled"), B.min_(B.var("mss"), 1428), B.min_(B.var("mss"), 1440)),
        B.ite_(B.var("ts_enabled"), B.min_(B.var("mss"), 1448), B.var("mss")),
    )

    rst_reset = [
        B.act_cancel("rtx_timer"), B.act_cancel("delack_timer"),
        B.act_cancel("persist_timer"), B.act_cancel("tw_timer"),
        B.act_cancel("keepalive_timer"),
        B.act_set("snd_buf", B.bytes_lit([])), B.act_set("ooo_buf", B.bytes_lit([])),
        B.act_set("ooo2_buf", B.bytes_lit([])),
        B.act_set("ooo3_buf", B.bytes_lit([])),
        B.act_set("ooo4_buf", B.bytes_lit([])),
        B.act_set("ooo_valid", False), B.act_set("ooo_has_fin", False),
        B.act_set("ooo2_valid", False), B.act_set("ooo2_has_fin", False),
        B.act_set("ooo3_valid", False), B.act_set("ooo3_has_fin", False),
        B.act_set("ooo4_valid", False), B.act_set("ooo4_has_fin", False),
        B.act_set("ws_enabled", False), B.act_set("snd_wscale", 0), B.act_set("rcv_wscale", 0),
        B.act_set("ts_enabled", False), B.act_set("ts_recent", 0), B.act_set("ts_clock", 100),
        B.act_set("srtt_ms", 0), B.act_set("rttvar_ms", 0),
        B.act_set("sack_ok", False), B.act_set("has_peer_sack", False),
        B.act_set("peer_sack_cnt", 0), B.act_set("_rtx_off", 0),
        B.act_set("ack_pending", False),
        B.act_set("ka_sent", 0), B.act_set("ka_enabled", False),
        B.act_set("nodelay", False), B.act_set("listen_backlog", 4), B.act_set("v6only", 0),
        B.act_set("cfg_rcv_wnd_max", 8192), B.act_set("cfg_snd_buf_max", 8192), B.act_set("cfg_delack_ms", 40),
        B.act_set("ca_bytes", 0), B.act_set("_ca_bump", 0), B.act_set("in_recovery", False),
        B.act_set("fin_queued", False), B.act_set("retries", 0), B.act_set("dupacks", 0),
        B.act_set("parent_slot", -1),
        B.act_set("remote_port", 0), B.act_set("local_port", 0),
    ]

    # After sliding snd_buf by acked bytes (includes Nagle RFC 896 check):
    def post_ack_send_chunk(new_sbuf, new_una, new_nxt, new_sw, new_cwnd):
        u_off = B.seq_dist_(new_una, new_nxt)
        ew = B.min_(new_sw, new_cwnd)
        unsent = B.sub_(B.b_len(new_sbuf), u_off)
        avail_w = B.sub_(ew, u_off)
        nagle_ok = B.or_(B.var("nodelay"), B.var("fin_queued"), B.eq_(u_off, 0), B.ge_(B.min_(avail_w, unsent), seg_mss))
        can_send = B.and_(
            B.gt_(B.b_len(new_sbuf), u_off),
            B.lt_(u_off, ew),
            nagle_ok,
        )
        chunk_len = B.min_(seg_mss, B.min_(avail_w, unsent))
        chunk_bytes = B.b_slice(new_sbuf, u_off, chunk_len)
        return can_send, chunk_len, chunk_bytes

    is_ip_any = lambda x: B.or_(B.eq_(B.b_len(x), 4), B.eq_(B.b_len(x), 16))
    ip_pair_ok = lambda a, b: B.and_(is_ip_any(a), B.eq_(B.b_len(a), B.b_len(b)))
    init_mss = B.ite_(B.eq_(B.b_len(B.ev("local_ip")), 16), 1440, 1460)
    max_syn_mss = B.ite_(B.eq_(B.b_len(B.ev("dst_ip")), 16), 1440, 1460)
    max_synack_mss = B.ite_(B.eq_(B.b_len(B.var("local_ip")), 16), 1440, 1460)

    transitions = [
        # 1. Passive LISTEN + incoming SYN fork + active OPEN
        B.rule("TCP.LISTEN", "CLOSED", "LISTEN", "app.listen",
               B.and_(B.or_(B.eq_(B.b_len(B.ev("local_ip")), 0), is_ip_any(B.ev("local_ip"))),
                      B.ge_(B.ev("local_port"), 1), B.le_(B.ev("local_port"), 65535)),
               [B.act_set("local_ip", B.b_slice(B.ev("local_ip"), 0, 16)),
                B.act_set("local_port", B.ev("local_port"))], ["L4.TCP"]),

        B.rule("TCP.CONNECT", "CLOSED", "SYN_SENT", "app.connect",
               B.and_(ip_pair_ok(B.ev("local_ip"), B.ev("remote_ip")),
                      B.ge_(B.ev("local_port"), 1), B.ge_(B.ev("remote_port"), 1)),
               [B.act_set("local_ip", B.b_slice(B.ev("local_ip"), 0, 16)),
                B.act_set("local_port", B.ev("local_port")),
                B.act_set("remote_ip", B.b_slice(B.ev("remote_ip"), 0, 16)),
                B.act_set("remote_port", B.ev("remote_port")),
                B.act_set("parent_slot", -1),
                B.act_set("iss", B.ev("iss")),
                B.act_set("snd_una", B.ev("iss")),
                B.act_set("snd_nxt", B.seq_add_(B.ev("iss"), 1)),
                B.act_set("snd_lbb", B.seq_add_(B.ev("iss"), 1)),
                B.act_set("rcv_wnd", B.var("cfg_rcv_wnd_max")), B.act_set("snd_wnd", 8192),
                B.act_set("mss", init_mss), B.act_set("cwnd", B.min_(B.var("cfg_snd_buf_max"), B.mul_(init_mss, 4))), B.act_set("ssthresh", 65535),
                B.act_set("ws_enabled", False), B.act_set("snd_wscale", 0), B.act_set("rcv_wscale", 0),
                B.act_set("ts_enabled", False), B.act_set("ts_recent", 0), B.act_set("ts_clock", 100),
                B.act_set("srtt_ms", 0), B.act_set("rttvar_ms", 0),
                B.act_set("sack_ok", False), B.act_set("has_peer_sack", False),
                B.act_set("peer_sack_cnt", 0), B.act_set("ack_pending", False),
                B.act_set("ka_sent", 0),
                B.act_set("ca_bytes", 0), B.act_set("in_recovery", False),
                B.act_set("rto_ms", 250), B.act_set("retries", 0),
                B.act_arm("rtx_timer", 250),
                tx_seg_opts(B.ev("iss"), B.seq_lit(0), 2, B.var("cfg_rcv_wnd_max"), syn_full_opts, B.bytes_lit([]))],
               ["L4.TCP"]),

        B.rule("TCP.LISTEN_SYN", "CLOSED", "SYN_RCVD", "net.listen_syn",
               B.and_(B.ev("is_syn"), B.not_(B.ev("is_ack")), B.not_(B.ev("is_rst")),
                      ip_pair_ok(B.ev("src_ip"), B.ev("dst_ip"))),
               [B.act_set("local_ip", B.b_slice(B.ev("dst_ip"), 0, 16)),
                B.act_set("remote_ip", B.b_slice(B.ev("src_ip"), 0, 16)),
                B.act_set("remote_port", B.ev("src_port")),
                B.act_set("irs", B.ev("seq")),
                B.act_set("rcv_nxt", B.seq_add_(B.ev("seq"), 1)),
                B.act_set("iss", B.seq_lit(1382023300)),
                B.act_set("snd_una", B.seq_lit(1382023300)),
                B.act_set("snd_nxt", B.seq_lit(1382023301)),
                B.act_set("snd_lbb", B.seq_lit(1382023301)),
                B.act_set("snd_wnd", B.min_(65535, B.max_(B.ev("wnd"), 1))),
                B.act_set("mss", B.ite_(B.gt_(B.ev("mss"), 0), B.min_(max_syn_mss, B.max_(B.ev("mss"), 536)), max_syn_mss)),
                B.act_set("ws_enabled", B.ge_(B.ev("ws"), 0)),
                B.act_set("snd_wscale", B.ite_(B.ge_(B.ev("ws"), 0), B.min_(9, B.ev("ws")), 0)),
                B.act_set("rcv_wscale", B.ite_(B.ge_(B.ev("ws"), 0), 2, 0)),
                B.act_set("sack_ok", B.ev("sack_ok")),
                B.act_set("has_peer_sack", False),
                B.act_set("peer_sack_cnt", 0), B.act_set("ack_pending", False),
                B.act_set("ts_enabled", B.ev("has_ts")),
                B.act_set("ts_clock", 100),
                B.act_set("ts_recent", B.ite_(B.ev("has_ts"), B.ev("ts_val"), 0)),
                B.act_set("srtt_ms", 0), B.act_set("rttvar_ms", 0),
                B.act_set("ca_bytes", 0), B.act_set("in_recovery", False),
                B.act_set("ka_sent", 0),
                B.act_set("rcv_wnd", B.var("cfg_rcv_wnd_max")), B.act_set("cwnd", B.min_(B.var("cfg_snd_buf_max"), B.mul_(B.var("mss"), 4))),
                B.act_set("ssthresh", 65535),
                B.act_set("rto_ms", 250), B.act_set("retries", 0),
                B.act_arm("rtx_timer", 250),
                tx_seg_opts(B.var("iss"), B.var("rcv_nxt"), 18, B.var("cfg_rcv_wnd_max"), synack_dyn_opts, B.bytes_lit([]))],
               ["L4.TCP"]),

        # 2. SYN_SENT -> ESTABLISHED or Simultaneous Open SYN_SENT + pure SYN -> SYN_RCVD
        *[B.rule(f"TCP.SYN_SENT_SYNACK{ka_tag}", "SYN_SENT", "ESTABLISHED", "net.seg",
               B.and_(B.not_(B.ev("is_rst")), B.ev("is_syn"), B.ev("is_ack"), B.eq_(B.ev("ack"), B.var("snd_nxt")), ka_g),
               [B.act_cancel("rtx_timer"),
                B.act_set("snd_una", B.ev("ack")),
                B.act_set("irs", B.ev("seq")),
                B.act_set("rcv_nxt", B.seq_add_(B.ev("seq"), 1)),
                B.act_set("snd_wnd", B.min_(65535, B.max_(B.ev("wnd"), 1))),
                B.act_set("mss", B.ite_(B.gt_(B.ev("mss"), 0), B.min_(max_synack_mss, B.max_(B.ev("mss"), 536)), max_synack_mss)),
                B.act_set("ws_enabled", B.ge_(B.ev("ws"), 0)),
                B.act_set("snd_wscale", B.ite_(B.ge_(B.ev("ws"), 0), B.min_(9, B.ev("ws")), 0)),
                B.act_set("rcv_wscale", B.ite_(B.ge_(B.ev("ws"), 0), 2, 0)),
                B.act_set("sack_ok", B.ev("sack_ok")),
                B.act_set("ts_enabled", B.ev("has_ts")),
                B.act_set("ts_clock", B.min_(1000000000, B.add_(B.var("ts_clock"), 10))),
                B.act_set("ts_recent", B.ite_(B.ev("has_ts"), B.ev("ts_val"), 0)),
                B.act_set("cwnd", B.min_(B.var("cfg_snd_buf_max"), B.mul_(B.var("mss"), 4))),
                B.act_set("retries", 0), B.act_set("rto_ms", 250), B.act_set("ka_sent", 0),
                *ka_tmr,
                tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 16, B.var("rcv_wnd"), None, B.bytes_lit([])),
                B.act_emit("connected", mss=B.var("mss"))],
               ["L4.TCP"])
          for ka_tag, ka_g, ka_tmr in (
              ("_KA", B.var("ka_enabled"), [B.act_arm("keepalive_timer", B.var("ka_idle_ms"))]),
              ("", B.not_(B.var("ka_enabled")), []),
          )],

        B.rule("TCP.SYN_SENT_SIMUL_SYN", "SYN_SENT", "SYN_RCVD", "net.seg",
               B.and_(B.not_(B.ev("is_rst")), B.ev("is_syn"), B.not_(B.ev("is_ack"))),
               [B.act_cancel("rtx_timer"),
                B.act_set("parent_slot", -1),
                B.act_set("irs", B.ev("seq")),
                B.act_set("rcv_nxt", B.seq_add_(B.ev("seq"), 1)),
                B.act_set("snd_wnd", B.min_(65535, B.max_(B.ev("wnd"), 1))),
                B.act_set("mss", B.ite_(B.gt_(B.ev("mss"), 0), B.min_(max_synack_mss, B.max_(B.ev("mss"), 536)), max_synack_mss)),
                B.act_set("ws_enabled", B.ge_(B.ev("ws"), 0)),
                B.act_set("snd_wscale", B.ite_(B.ge_(B.ev("ws"), 0), B.min_(9, B.ev("ws")), 0)),
                B.act_set("rcv_wscale", B.ite_(B.ge_(B.ev("ws"), 0), 2, 0)),
                B.act_set("sack_ok", B.ev("sack_ok")),
                B.act_set("ts_enabled", B.ev("has_ts")),
                B.act_set("ts_clock", B.min_(1000000000, B.add_(B.var("ts_clock"), 10))),
                B.act_set("ts_recent", B.ite_(B.ev("has_ts"), B.ev("ts_val"), 0)),
                B.act_set("cwnd", B.min_(B.var("cfg_snd_buf_max"), B.mul_(B.var("mss"), 4))),
                B.act_set("retries", 0), B.act_set("rto_ms", 250),
                B.act_arm("rtx_timer", 250),
                tx_seg_opts(B.var("iss"), B.var("rcv_nxt"), 18, B.var("cfg_rcv_wnd_max"), synack_dyn_opts, B.bytes_lit([]))],
               ["L4.TCP"]),

        # 3. SYN_RCVD -> ESTABLISHED (passive accepted only on 3WHS complete, or active simultaneous connected)
        *[B.rule(f"TCP.SYN_RCVD_ACK_PASS{ka_tag}", "SYN_RCVD", "ESTABLISHED", "net.seg",
               B.and_(B.not_(B.ev("is_rst")), B.ev("is_ack"), B.eq_(B.ev("ack"), B.var("snd_nxt")),
                      B.ge_(B.var("parent_slot"), 0), ka_g),
               [B.act_cancel("rtx_timer"),
                B.act_set("ts_clock", B.min_(1000000000, B.add_(B.var("ts_clock"), 10))),
                B.act_set("ts_recent", B.ite_(B.and_(B.var("ts_enabled"), B.ev("has_ts")), B.ev("ts_val"), B.var("ts_recent"))),
                B.act_set("snd_una", B.ev("ack")),
                B.act_set("snd_wnd", B.ite_(
                    B.var("ws_enabled"),
                    scale_up(B.min_(65535, B.max_(B.ev("wnd"), 0)), B.var("snd_wscale")),
                    B.min_(65535, B.max_(B.ev("wnd"), 0)),
                )),
                B.act_set("retries", 0), B.act_set("rto_ms", 250), B.act_set("ka_sent", 0),
                *ka_tmr,
                B.act_emit("accepted", parent_slot=B.var("parent_slot"), remote_ip=B.var("remote_ip"), remote_port=B.var("remote_port"))],
               ["L4.TCP"])
          for ka_tag, ka_g, ka_tmr in (
              ("_KA", B.var("ka_enabled"), [B.act_arm("keepalive_timer", B.var("ka_idle_ms"))]),
              ("", B.not_(B.var("ka_enabled")), []),
          )],
        *[B.rule(f"TCP.SYN_RCVD_ACK_CONN{ka_tag}", "SYN_RCVD", "ESTABLISHED", "net.seg",
               B.and_(B.not_(B.ev("is_rst")), B.ev("is_ack"), B.eq_(B.ev("ack"), B.var("snd_nxt")),
                      B.lt_(B.var("parent_slot"), 0), ka_g),
               [B.act_cancel("rtx_timer"),
                B.act_set("ts_clock", B.min_(1000000000, B.add_(B.var("ts_clock"), 10))),
                B.act_set("ts_recent", B.ite_(B.and_(B.var("ts_enabled"), B.ev("has_ts")), B.ev("ts_val"), B.var("ts_recent"))),
                B.act_set("snd_una", B.ev("ack")),
                B.act_set("snd_wnd", B.ite_(
                    B.var("ws_enabled"),
                    scale_up(B.min_(65535, B.max_(B.ev("wnd"), 0)), B.var("snd_wscale")),
                    B.min_(65535, B.max_(B.ev("wnd"), 0)),
                )),
                B.act_set("retries", 0), B.act_set("rto_ms", 250), B.act_set("ka_sent", 0),
                *ka_tmr,
                B.act_emit("connected", mss=B.var("mss"))],
               ["L4.TCP"])
          for ka_tag, ka_g, ka_tmr in (
              ("_KA", B.var("ka_enabled"), [B.act_arm("keepalive_timer", B.var("ka_idle_ms"))]),
              ("", B.not_(B.var("ka_enabled")), []),
          )],
    ]

    # RFC 5961 §3.2 blind RST protection & §4 blind SYN Challenge ACK
    transitions.append(B.rule(
        "TCP.RST_SYN_SENT", "SYN_SENT", "CLOSED", "net.seg",
        B.and_(B.ev("is_rst"), B.ev("is_ack"), B.eq_(B.ev("ack"), B.var("snd_nxt"))),
        [*rst_reset, B.act_emit("closed", reason=1)], ["L4.TCP"],
    ))
    transitions.append(B.rule(
        "TCP.RST_SYN_SENT_IGN", "SYN_SENT", "SYN_SENT", "net.seg",
        B.and_(B.ev("is_rst"), B.not_(B.and_(B.ev("is_ack"), B.eq_(B.ev("ack"), B.var("snd_nxt"))))),
        [], ["L4.TCP"],
    ))
    for st in ["SYN_RCVD", "ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT", "CLOSING", "LAST_ACK"]:
        rst_in_win = B.and_(
            B.seq_gt_(B.ev("seq"), B.var("rcv_nxt")),
            B.le_(B.seq_dist_(B.var("rcv_nxt"), B.ev("seq")), B.max_(1, B.var("rcv_wnd"))),
        )
        transitions.append(B.rule(
            f"TCP.RST_{st}", st, "CLOSED", "net.seg",
            B.and_(B.ev("is_rst"), B.eq_(B.ev("seq"), B.var("rcv_nxt"))),
            [*rst_reset, B.act_emit("closed", reason=1)], ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.RST_BLIND_CHAL_{st}", st, st, "net.seg",
            B.and_(B.ev("is_rst"), B.ne_(B.ev("seq"), B.var("rcv_nxt")), rst_in_win),
            [tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 16, B.var("rcv_wnd"), None, B.bytes_lit([])),
             B.act_set("challenge_acks", B.min_(1000000000, B.add_(B.var("challenge_acks"), 1)))],
            ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.RST_BLIND_DROP_{st}", st, st, "net.seg",
            B.and_(B.ev("is_rst"), B.ne_(B.ev("seq"), B.var("rcv_nxt")), B.not_(rst_in_win)),
            [], ["L4.TCP"],
        ))
    for st in ["ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT", "CLOSING", "LAST_ACK"]:
        transitions.append(B.rule(
            f"TCP.SYN_CHAL_{st}", st, st, "net.seg",
            B.and_(B.not_(B.ev("is_rst")), B.ev("is_syn")),
            [tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 16, B.var("rcv_wnd"), None, B.bytes_lit([])),
             B.act_set("challenge_acks", B.min_(1000000000, B.add_(B.var("challenge_acks"), 1)))],
            ["L4.TCP"],
        ))

    # RST in TIME_WAIT ignored cleanly per RFC 9293
    transitions.append(B.rule("TCP.RST_TW", "TIME_WAIT", "TIME_WAIT", "net.seg", B.ev("is_rst"), [], ["L4.TCP"]))

    # In-order + ACK + FIN + 4-slot OOO + 3-block SACK + NewReno + TS-RTT rules
    in_order_states = ["ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT", "CLOSING", "LAST_ACK"]
    for st in in_order_states:
        in_ord = B.and_(B.not_(B.ev("is_rst")), B.not_(B.ev("is_syn")), B.eq_(B.ev("seq"), B.var("rcv_nxt")))
        dlen = B.b_len(B.ev("data"))
        can_rx = (st in ("ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2"))
        take_n = B.min_(dlen, B.var("rcv_wnd")) if can_rx else 0
        rx_slice = B.b_slice(B.ev("data"), 0, take_n) if can_rx else B.bytes_lit([])
        rcv_nxt1 = B.seq_add_(B.ev("seq"), take_n)
        rcv_wnd1 = B.sub_(B.var("rcv_wnd"), take_n)

        # Coalesce sorted packed 4-slot OOO chain (slots 1..4) with O(1) AST depth
        ooo_l1 = B.b_len(B.var("ooo_buf"))
        ooo_l2 = B.b_len(B.var("ooo2_buf"))
        ooo_l3 = B.b_len(B.var("ooo3_buf"))
        ooo_l4 = B.b_len(B.var("ooo4_buf"))
        c1 = B.and_(B.var("ooo_valid"), B.eq_(rcv_nxt1, B.var("ooo_seq")), B.le_(ooo_l1, rcv_wnd1)) if can_rx else False
        c2 = B.and_(c1, B.var("ooo2_valid"), B.eq_(B.seq_add_(B.var("ooo_seq"), ooo_l1), B.var("ooo2_seq")), B.le_(B.add_(ooo_l1, ooo_l2), rcv_wnd1)) if can_rx else False
        c3 = B.and_(c2, B.var("ooo3_valid"), B.eq_(B.seq_add_(B.var("ooo2_seq"), ooo_l2), B.var("ooo3_seq")), B.le_(B.add_(ooo_l1, ooo_l2, ooo_l3), rcv_wnd1)) if can_rx else False
        c4 = B.and_(c3, B.var("ooo4_valid"), B.eq_(B.seq_add_(B.var("ooo3_seq"), ooo_l3), B.var("ooo4_seq")), B.le_(B.add_(ooo_l1, ooo_l2, ooo_l3, ooo_l4), rcv_wnd1)) if can_rx else False

        got_fin = B.or_(
            B.ev("is_fin"),
            B.and_(c1, B.var("ooo_has_fin")),
            B.and_(c2, B.var("ooo2_has_fin")),
            B.and_(c3, B.var("ooo3_has_fin")),
            B.and_(c4, B.var("ooo4_has_fin")),
        )

        # Process ACK against [snd_una .. snd_una + len(snd_buf) + (fin_queued?1:0)]
        max_ack_seq = B.seq_add_(B.var("snd_una"), B.add_(B.b_len(B.var("snd_buf")), B.ite_(B.var("fin_queued"), 1, 0)))
        ack_advances = B.and_(
            B.ev("is_ack"),
            B.seq_gt_(B.ev("ack"), B.var("snd_una")),
            B.seq_le_(B.ev("ack"), max_ack_seq),
        )
        total_acked = B.ite_(ack_advances, B.seq_dist_(B.var("snd_una"), B.ev("ack")), 0)
        data_acked = B.min_(total_acked, B.b_len(B.var("snd_buf")))
        new_una = B.ite_(ack_advances, B.ev("ack"), B.var("snd_una"))
        new_nxt_after_ack = B.ite_(B.seq_lt_(B.var("snd_nxt"), new_una), new_una, B.var("snd_nxt"))
        new_sbuf = B.ite_(ack_advances, B.b_slice(B.var("snd_buf"), data_acked, B.sub_(B.b_len(B.var("snd_buf")), data_acked)), B.var("snd_buf"))
        raw_sw = B.min_(65535, B.max_(B.ev("wnd"), 0))
        scaled_sw = B.ite_(B.var("ws_enabled"), scale_up(raw_sw, B.var("snd_wscale")), raw_sw)
        new_sw = B.ite_(B.ev("is_ack"), scaled_sw, B.var("snd_wnd"))
        fin_acked_now = B.and_(B.var("fin_queued"), B.gt_(total_acked, data_acked))

        # DupACK & NewReno/SACK selective multi-hole retransmit detection (linear O(1) guard)
        is_dupack = B.and_(
            B.ev("is_ack"), B.not_(ack_advances), B.eq_(B.ev("ack"), B.var("snd_una")),
            B.eq_(dlen, 0), B.not_(B.ev("is_fin")), B.gt_(B.b_len(B.var("snd_buf")), 0),
        )
        new_dups = B.ite_(ack_advances, 0, B.ite_(is_dupack, B.add_(B.var("dupacks"), 1), B.var("dupacks")))
        enter_fast_rtx = B.and_(B.not_(B.var("in_recovery")), B.eq_(new_dups, 3))
        partial_ack_rtx = (
            B.and_(B.var("in_recovery"), ack_advances, B.gt_(data_acked, 0), B.seq_lt_(B.ev("ack"), B.var("recover_seq")))
            if st == "ESTABLISHED"
            else False
        )
        sack_dupack_rtx = (
            B.and_(
                is_dupack, B.var("in_recovery"), B.var("sack_ok"), B.gt_(B.var("peer_sack_cnt"), 0),
                B.seq_ge_(B.var("sack_rtx_nxt"), B.var("snd_una")),
                B.seq_lt_(B.var("sack_rtx_nxt"), B.var("snd_nxt")),
                B.lt_(B.seq_dist_(B.var("snd_una"), B.var("sack_rtx_nxt")), B.b_len(B.var("snd_buf"))),
            )
            if st == "ESTABLISHED"
            else False
        )
        fast_rtx = B.or_(enter_fast_rtx, partial_ack_rtx, sack_dupack_rtx)

        new_cwnd_preview = B.ite_(
            B.and_(B.var("in_recovery"), ack_advances, B.seq_ge_(B.ev("ack"), B.var("recover_seq"))),
            B.var("ssthresh"),
            B.ite_(
                B.and_(ack_advances, B.gt_(data_acked, 0)),
                B.ite_(
                    B.lt_(B.var("cwnd"), B.var("ssthresh")),
                    B.min_(262144, B.add_(B.var("cwnd"), B.min_(data_acked, seg_mss))),
                    B.ite_(
                        B.ge_(B.add_(B.var("ca_bytes"), data_acked), B.var("cwnd")),
                        B.min_(262144, B.add_(B.var("cwnd"), seg_mss)),
                        B.var("cwnd"),
                    ),
                ),
                B.var("cwnd"),
            ),
        )
        can_tx, tx_len, tx_chunk = post_ack_send_chunk(new_sbuf, new_una, new_nxt_after_ack, new_sw, new_cwnd_preview)

        ooo_total_g = B.ite_(c4, B.add_(ooo_l1, ooo_l2, ooo_l3, ooo_l4),
                      B.ite_(c3, B.add_(ooo_l1, ooo_l2, ooo_l3),
                      B.ite_(c2, B.add_(ooo_l1, ooo_l2),
                      B.ite_(c1, ooo_l1, 0))))
        total_rx = B.add_(take_n, ooo_total_g)
        has_unacked_post = B.gt_(B.b_len(new_sbuf), 0)
        ack_needed = B.or_(B.gt_(total_rx, 0), got_fin)

        rh = B.var("_rx_hit")
        empty_b = B.bytes_lit([])
        set_rx_hit = B.act_set("_rx_hit", B.ite_(c4, 4, B.ite_(c3, 3, B.ite_(c2, 2, B.ite_(c1, 1, 0)))))
        combined_rx = B.b_concat(
            rx_slice,
            B.ite_(B.ge_(rh, 1), B.var("ooo_buf"), empty_b),
            B.ite_(B.ge_(rh, 2), B.var("ooo2_buf"), empty_b),
            B.ite_(B.ge_(rh, 3), B.var("ooo3_buf"), empty_b),
            B.ite_(B.ge_(rh, 4), B.var("ooo4_buf"), empty_b),
        )
        rx_take_v = B.ite_(B.eq_(rh, 4), B.add_(ooo_l1, ooo_l2, ooo_l3, ooo_l4),
                    B.ite_(B.eq_(rh, 3), B.add_(ooo_l1, ooo_l2, ooo_l3),
                    B.ite_(B.eq_(rh, 2), B.add_(ooo_l1, ooo_l2),
                    B.ite_(B.eq_(rh, 1), ooo_l1, 0))))
        got_fin_v = B.or_(
            B.ev("is_fin"),
            B.and_(B.ge_(rh, 1), B.var("ooo_has_fin")),
            B.and_(B.ge_(rh, 2), B.var("ooo2_has_fin")),
            B.and_(B.ge_(rh, 3), B.var("ooo3_has_fin")),
            B.and_(B.ge_(rh, 4), B.var("ooo4_has_fin")),
        )
        def _coalesce_pick(cur, s2, s3, s4, clr_ge):
            return B.ite_(B.eq_(rh, 1), s2, B.ite_(B.eq_(rh, 2), s3, B.ite_(B.eq_(rh, 3), s4, B.ite_(B.ge_(rh, clr_ge), False, cur))))
        def _coalesce_seq(cur, s2, s3, s4):
            return B.ite_(B.eq_(rh, 1), s2, B.ite_(B.eq_(rh, 2), s3, B.ite_(B.eq_(rh, 3), s4, cur)))
        def _coalesce_buf(cur, s2, s3, s4, clr_ge):
            return B.ite_(B.eq_(rh, 1), B.b_slice(s2, 0, 1460),
                          B.ite_(B.eq_(rh, 2), B.b_slice(s3, 0, 1460),
                                 B.ite_(B.eq_(rh, 3), B.b_slice(s4, 0, 1460),
                                        B.ite_(B.ge_(rh, clr_ge), empty_b, B.b_slice(cur, 0, 1460)))))
        rx_update_acts = [
            B.act_set("rcv_nxt", B.seq_add_(rcv_nxt1, B.add_(rx_take_v, B.ite_(got_fin_v, 1, 0)))),
            B.act_set("rcv_wnd", B.sub_(rcv_wnd1, B.min_(rx_take_v, rcv_wnd1))),
            B.act_set("ooo_valid", _coalesce_pick(B.var("ooo_valid"), B.var("ooo2_valid"), B.var("ooo3_valid"), B.var("ooo4_valid"), 4)),
            B.act_set("ooo_has_fin", _coalesce_pick(B.var("ooo_has_fin"), B.var("ooo2_has_fin"), B.var("ooo3_has_fin"), B.var("ooo4_has_fin"), 4)),
            B.act_set("ooo_seq", _coalesce_seq(B.var("ooo_seq"), B.var("ooo2_seq"), B.var("ooo3_seq"), B.var("ooo4_seq"))),
            B.act_set("ooo_buf", _coalesce_buf(B.var("ooo_buf"), B.var("ooo2_buf"), B.var("ooo3_buf"), B.var("ooo4_buf"), 4)),
            B.act_set("ooo2_valid", B.ite_(B.eq_(rh, 1), B.var("ooo3_valid"), B.ite_(B.eq_(rh, 2), B.var("ooo4_valid"), B.ite_(B.ge_(rh, 3), False, B.var("ooo2_valid"))))),
            B.act_set("ooo2_has_fin", B.ite_(B.eq_(rh, 1), B.var("ooo3_has_fin"), B.ite_(B.eq_(rh, 2), B.var("ooo4_has_fin"), B.ite_(B.ge_(rh, 3), False, B.var("ooo2_has_fin"))))),
            B.act_set("ooo2_seq", B.ite_(B.eq_(rh, 1), B.var("ooo3_seq"), B.ite_(B.eq_(rh, 2), B.var("ooo4_seq"), B.var("ooo2_seq")))),
            B.act_set("ooo2_buf", B.ite_(B.eq_(rh, 1), B.b_slice(B.var("ooo3_buf"), 0, 1460), B.ite_(B.eq_(rh, 2), B.b_slice(B.var("ooo4_buf"), 0, 1460), B.ite_(B.ge_(rh, 3), empty_b, B.b_slice(B.var("ooo2_buf"), 0, 1460))))),
            B.act_set("ooo3_valid", B.ite_(B.eq_(rh, 1), B.var("ooo4_valid"), B.ite_(B.ge_(rh, 2), False, B.var("ooo3_valid")))),
            B.act_set("ooo3_has_fin", B.ite_(B.eq_(rh, 1), B.var("ooo4_has_fin"), B.ite_(B.ge_(rh, 2), False, B.var("ooo3_has_fin")))),
            B.act_set("ooo3_seq", B.ite_(B.eq_(rh, 1), B.var("ooo4_seq"), B.var("ooo3_seq"))),
            B.act_set("ooo3_buf", B.ite_(B.eq_(rh, 1), B.b_slice(B.var("ooo4_buf"), 0, 1460), B.ite_(B.ge_(rh, 2), empty_b, B.b_slice(B.var("ooo3_buf"), 0, 1460)))),
            B.act_set("ooo4_valid", B.ite_(B.ge_(rh, 1), False, B.var("ooo4_valid"))),
            B.act_set("ooo4_has_fin", B.ite_(B.ge_(rh, 1), False, B.var("ooo4_has_fin"))),
            B.act_set("ooo4_buf", B.ite_(B.ge_(rh, 1), empty_b, B.b_slice(B.var("ooo4_buf"), 0, 1460))),
        ]

        data_acked_v = B.min_(B.var("_tx_acked"), B.b_len(B.var("snd_buf")))
        fin_acked_v = B.and_(B.var("fin_queued"), B.gt_(B.var("_tx_acked"), B.b_len(B.var("snd_buf"))))
        is_dupack_v = B.and_(
            B.ev("is_ack"), B.eq_(B.var("_tx_acked"), 0), B.eq_(B.ev("ack"), B.var("snd_una")),
            B.eq_(dlen, 0), B.not_(B.ev("is_fin")), B.gt_(B.b_len(B.var("snd_buf")), 0),
        )
        enter_rtx_v = B.and_(is_dupack_v, B.not_(B.var("in_recovery")), B.eq_(B.var("dupacks"), 2))
        partial_ack_v = B.and_(
            B.var("in_recovery"), B.gt_(data_acked_v, 0), B.seq_lt_(B.ev("ack"), B.var("recover_seq"))
        )
        full_ack_v = B.and_(
            B.var("in_recovery"), B.gt_(B.var("_tx_acked"), 0), B.seq_ge_(B.ev("ack"), B.var("recover_seq"))
        )

        # Jacobson/Karels RTT estimator when Timestamps are active and ack advances
        ts_sample_ok = B.and_(
            B.var("ts_enabled"), B.ev("has_ts"), B.gt_(B.var("_tx_acked"), 0),
            B.gt_(B.ev("ts_ecr"), 0), B.le_(B.ev("ts_ecr"), B.var("ts_clock")),
        )
        def _div4_u16(xe):
            p = B.pack32be(B.mul_(xe, 64))
            return B.add_(B.mul_(B.b_at(p, 1), 256), B.b_at(p, 2))

        rtt_diff = B.add_(B.sub_(B.var("ts_clock"), B.ev("ts_ecr")), 0)
        rtt_sample = B.clamp_(rtt_diff, 10, 12000)
        rtt_err = B.min_(12000, B.ite_(B.ge_(rtt_sample, B.var("srtt_ms")), B.sub_(rtt_sample, B.var("srtt_ms")), B.sub_(B.var("srtt_ms"), rtt_sample)))
        new_rttvar_e = B.ite_(
            B.eq_(B.var("srtt_ms"), 0),
            B.clamp_(B.u16_div2(rtt_sample), 1, 12000),
            B.clamp_(B.add_(B.sub_(B.var("rttvar_ms"), _div4_u16(B.var("rttvar_ms"))), _div4_u16(rtt_err)), 1, 12000),
        )
        new_srtt_e = B.ite_(
            B.eq_(B.var("srtt_ms"), 0),
            rtt_sample,
            B.clamp_(B.add_(B.sub_(B.var("srtt_ms"), _u16_div8(B, B.var("srtt_ms"))), _u16_div8(B, rtt_sample)), 10, 12000),
        )

        raw_sw_v = B.min_(65535, B.max_(B.ev("wnd"), 0))
        new_sw_v = B.ite_(
            B.ev("is_ack"),
            B.ite_(B.var("ws_enabled"), scale_up(raw_sw_v, B.var("snd_wscale")), raw_sw_v),
            B.var("snd_wnd"),
        )
        ca_sum_v = B.add_(B.var("ca_bytes"), data_acked_v)
        nxt_after_ack_post = B.ite_(B.seq_lt_(B.var("snd_nxt"), B.var("snd_una")), B.var("snd_una"), B.var("snd_nxt"))
        rto_var_term = B.ite_(B.ge_(B.var("rttvar_ms"), 50), B.mul_(B.var("rttvar_ms"), 4), 200)
        rto_raw_sum = B.add_(B.var("srtt_ms"), rto_var_term)
        rto_floor_200 = B.min_(12000, B.add_(200, B.sub_(rto_raw_sum, B.min_(200, rto_raw_sum))))
        rto_first = B.min_(12000, B.add_(rtt_sample, 200))
        ssthresh_floor = B.mul_(seg_mss, 2)

        ev_sack_ok = B.and_(B.var("sack_ok"), B.gt_(B.ev("sack_cnt"), 0))
        sack_dupack_rtx_v = (
            B.and_(
                is_dupack_v, B.var("in_recovery"), B.var("sack_ok"), B.gt_(B.var("peer_sack_cnt"), 0),
                B.seq_ge_(B.var("sack_rtx_nxt"), B.var("snd_una")),
                B.seq_lt_(B.var("sack_rtx_nxt"), B.var("snd_nxt")),
                B.lt_(B.seq_dist_(B.var("snd_una"), B.var("sack_rtx_nxt")), B.b_len(B.var("snd_buf"))),
            )
            if st == "ESTABLISHED"
            else False
        )
        max_ev_sr = B.ite_(
            B.and_(B.ge_(B.ev("sack_cnt"), 3), B.seq_gt_(B.ev("sack3_r"), B.ev("sack_r"))), B.ev("sack3_r"),
            B.ite_(B.and_(B.ge_(B.ev("sack_cnt"), 2), B.seq_gt_(B.ev("sack2_r"), B.ev("sack_r"))), B.ev("sack2_r"), B.ev("sack_r")),
        )
        ka_rx_acts = (
            [B.act_set("ka_sent", 0)]
            if st in ("ESTABLISHED", "CLOSE_WAIT")
            else []
        )
        def _skip_one_sack(idx, sl, sr):
            return B.act_set(
                "sack_rtx_nxt",
                B.ite_(B.and_(B.ge_(B.var("peer_sack_cnt"), idx),
                              B.seq_ge_(B.var("sack_rtx_nxt"), sl),
                              B.seq_lt_(B.var("sack_rtx_nxt"), sr)),
                       sr, B.var("sack_rtx_nxt")),
            )

        tx_ack_state_acts = [
            B.act_set("_tx_acked", total_acked),
            B.act_set("rto_ms", B.ite_(
                B.gt_(B.var("_tx_acked"), 0),
                B.ite_(B.gt_(B.var("srtt_ms"), 0), rto_floor_200,
                       B.ite_(ts_sample_ok, rto_first, 250)),
                B.var("rto_ms"),
            )),
            B.act_set("rttvar_ms", B.ite_(ts_sample_ok, new_rttvar_e, B.var("rttvar_ms"))),
            B.act_set("srtt_ms", B.ite_(ts_sample_ok, new_srtt_e, B.var("srtt_ms"))),
            B.act_set("_ca_bump", B.ite_(
                B.and_(B.not_(B.var("in_recovery")), B.not_(enter_rtx_v), B.gt_(data_acked_v, 0),
                       B.ge_(B.var("cwnd"), B.var("ssthresh")), B.ge_(ca_sum_v, B.var("cwnd"))),
                1, 0,
            )),
            B.act_set("ca_bytes", B.ite_(
                B.or_(enter_rtx_v, partial_ack_v, full_ack_v, B.lt_(B.var("cwnd"), B.var("ssthresh"))),
                0,
                B.ite_(B.gt_(data_acked_v, 0),
                       B.ite_(B.eq_(B.var("_ca_bump"), 1),
                              B.max_(B.sub_(ca_sum_v, B.var("cwnd")), 0),
                              B.min_(262144, ca_sum_v)),
                       B.var("ca_bytes")),
            )),
            B.act_set("ssthresh", B.ite_(
                enter_rtx_v,
                B.max_(u32_div2(B.min_(B.var("cwnd"), B.var("snd_wnd"))), ssthresh_floor),
                B.var("ssthresh"),
            )),
            B.act_set("cwnd", B.ite_(
                B.or_(enter_rtx_v, full_ack_v), B.var("ssthresh"),
                B.ite_(partial_ack_v,
                       B.min_(262144, B.max_(B.add_(B.sub_(B.var("cwnd"), data_acked_v), seg_mss), seg_mss)),
                       B.ite_(B.and_(B.gt_(data_acked_v, 0), B.lt_(B.var("cwnd"), B.var("ssthresh"))),
                              B.min_(262144, B.add_(B.var("cwnd"), B.min_(data_acked_v, seg_mss))),
                              B.ite_(B.eq_(B.var("_ca_bump"), 1),
                                     B.min_(262144, B.add_(B.var("cwnd"), seg_mss)),
                                     B.var("cwnd")))),
            )),
            B.act_set("_rtx_off", B.ite_(
                sack_dupack_rtx_v,
                B.clamp_(B.seq_dist_(B.var("snd_una"), B.var("sack_rtx_nxt")), 0, 32768),
                0,
            )),
            B.act_set("sack_rtx_nxt", B.ite_(
                enter_rtx_v,
                B.seq_add_(B.var("snd_una"), B.min_(seg_mss, B.b_len(B.var("snd_buf")))),
                B.ite_(partial_ack_v,
                       B.seq_add_(B.ev("ack"), B.min_(seg_mss, B.max_(0, B.sub_(B.b_len(B.var("snd_buf")), data_acked_v)))),
                       B.ite_(sack_dupack_rtx_v,
                              B.seq_add_(B.var("sack_rtx_nxt"), B.min_(seg_mss, B.max_(0, B.sub_(B.b_len(B.var("snd_buf")), B.var("_rtx_off"))))),
                              B.var("sack_rtx_nxt"))),
            )),
            B.act_set("peer_sack_cnt", B.ite_(
                ev_sack_ok,
                B.clamp_(B.ev("sack_cnt"), 0, 3),
                B.ite_(B.and_(B.gt_(B.var("_tx_acked"), 0), B.seq_ge_(B.ev("ack"), B.var("sack_high_r"))), 0, B.var("peer_sack_cnt")),
            )),
            B.act_set("sack1_l", B.ite_(ev_sack_ok, B.ev("sack_l"), B.var("sack1_l"))),
            B.act_set("sack1_r", B.ite_(ev_sack_ok, B.ev("sack_r"), B.var("sack1_r"))),
            B.act_set("sack2_l", B.ite_(ev_sack_ok, B.ev("sack2_l"), B.var("sack2_l"))),
            B.act_set("sack2_r", B.ite_(ev_sack_ok, B.ev("sack2_r"), B.var("sack2_r"))),
            B.act_set("sack3_l", B.ite_(ev_sack_ok, B.ev("sack3_l"), B.var("sack3_l"))),
            B.act_set("sack3_r", B.ite_(ev_sack_ok, B.ev("sack3_r"), B.var("sack3_r"))),
            _skip_one_sack(1, B.var("sack1_l"), B.var("sack1_r")),
            _skip_one_sack(2, B.var("sack2_l"), B.var("sack2_r")),
            _skip_one_sack(3, B.var("sack3_l"), B.var("sack3_r")),
            B.act_set("recover_seq", B.ite_(enter_rtx_v, B.var("snd_nxt"), B.var("recover_seq"))),
            B.act_set("in_recovery", B.ite_(enter_rtx_v, True, B.ite_(full_ack_v, False, B.var("in_recovery")))),
            B.act_set("dupacks", B.ite_(B.gt_(B.var("_tx_acked"), 0), 0, B.ite_(is_dupack_v, B.add_(B.var("dupacks"), 1), B.var("dupacks")))),
            B.act_set("retries", B.ite_(B.gt_(B.var("_tx_acked"), 0), 0, B.var("retries"))),
            B.act_set("fin_queued", B.and_(B.var("fin_queued"), B.not_(fin_acked_v))),
            B.act_set("snd_buf", B.ite_(B.gt_(data_acked_v, 0),
                                        B.b_slice(B.var("snd_buf"), data_acked_v,
                                                  B.min_(32768, B.sub_(B.b_len(B.var("snd_buf")), data_acked_v))),
                                        B.var("snd_buf"))),
            B.act_set("snd_una", B.ite_(B.gt_(B.var("_tx_acked"), 0), B.ev("ack"), B.var("snd_una"))),
            B.act_set("sack_high_r", B.ite_(
                B.and_(ev_sack_ok, B.seq_gt_(max_ev_sr, B.var("snd_una"))),
                max_ev_sr, B.var("sack_high_r"),
            )),
            B.act_set("has_peer_sack", B.ite_(
                B.and_(ev_sack_ok, B.seq_gt_(max_ev_sr, B.var("snd_una"))),
                True,
                B.and_(B.var("has_peer_sack"), B.seq_gt_(B.var("sack_high_r"), B.var("snd_una"))),
            )),
            B.act_set("snd_wnd", new_sw_v),
            B.act_set("ts_recent", B.ite_(B.and_(B.var("ts_enabled"), B.ev("has_ts")), B.ev("ts_val"), B.var("ts_recent"))),
            B.act_set("ts_clock", B.min_(1000000000, B.add_(B.var("ts_clock"), 10))),
            *ka_rx_acts,
        ]

        can_tx_post, tx_len_post, tx_chunk_post = post_ack_send_chunk(
            B.var("snd_buf"), B.var("snd_una"), nxt_after_ack_post, B.var("snd_wnd"), B.var("cwnd")
        )
        post_rtx_seg = tx_seg(
            B.seq_add_(B.var("snd_una"), B.var("_rtx_off")), B.var("rcv_nxt"), 24, B.var("rcv_wnd"), None,
            B.b_slice(B.var("snd_buf"), B.var("_rtx_off"), B.min_(seg_mss, B.max_(0, B.sub_(B.b_len(B.var("snd_buf")), B.var("_rtx_off"))))),
        )
        fin_with_pump = B.and_(
            B.var("fin_queued"),
            B.eq_(B.add_(B.seq_dist_(B.var("snd_una"), nxt_after_ack_post), tx_len_post), B.b_len(B.var("snd_buf"))),
        )
        post_pump_seg = tx_seg(
            nxt_after_ack_post, B.var("rcv_nxt"),
            B.ite_(fin_with_pump, 25, 24), B.var("rcv_wnd"), None, tx_chunk_post,
        )
        post_ack_seg = tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 16, B.var("rcv_wnd"), None, B.bytes_lit([]))
        clear_delack = [B.act_cancel("delack_timer"), B.act_set("ack_pending", False)]
        set_nxt_pump = B.act_set(
            "snd_nxt",
            B.ite_(can_tx_post, B.seq_add_(nxt_after_ack_post, B.add_(tx_len_post, B.ite_(fin_with_pump, 1, 0))), nxt_after_ack_post),
        )
        set_nxt_nopump = B.act_set("snd_nxt", nxt_after_ack_post)

        if st == "ESTABLISHED":
            rx_emit = B.act_emit("tcp_rx_data", data=combined_rx)
            imm_ack_est = B.or_(B.ev("is_psh"), B.var("ack_pending"), c1, B.le_(B.var("cfg_delack_ms"), 0))

            for fin_tag, fin_cond, nxt_st, eof_acts in (
                ("NOFIN", B.not_(got_fin), "ESTABLISHED", []),
                ("FIN", got_fin, "CLOSE_WAIT", [B.act_emit("peer_eof")]),
            ):
                transitions.append(B.rule(
                    f"TCP.EST_FASTRTX_{fin_tag}", "ESTABLISHED", nxt_st, "net.seg",
                    B.and_(in_ord, fin_cond, fast_rtx),
                    [set_rx_hit, rx_emit, *eof_acts, *rx_update_acts, *tx_ack_state_acts, *clear_delack,
                     post_rtx_seg, set_nxt_nopump, B.act_arm("rtx_timer", B.var("rto_ms"))],
                    ["L4.TCP"],
                ))
                transitions.append(B.rule(
                    f"TCP.EST_PUMP_{fin_tag}", "ESTABLISHED", nxt_st, "net.seg",
                    B.and_(in_ord, fin_cond, B.not_(fast_rtx), can_tx),
                    [set_rx_hit, rx_emit, *eof_acts, *rx_update_acts, *tx_ack_state_acts, *clear_delack,
                     post_pump_seg, set_nxt_pump, B.act_arm("rtx_timer", B.var("rto_ms"))],
                    ["L4.TCP"],
                ))
                if fin_tag == "NOFIN":
                    transitions.append(B.rule(
                        f"TCP.EST_ACK_PEND_{fin_tag}", "ESTABLISHED", nxt_st, "net.seg",
                        B.and_(in_ord, fin_cond, B.not_(fast_rtx), B.not_(can_tx), ack_needed, has_unacked_post, imm_ack_est),
                        [set_rx_hit, rx_emit, *eof_acts, *rx_update_acts, *tx_ack_state_acts,
                         set_nxt_nopump, *clear_delack, post_ack_seg, B.act_arm("rtx_timer", B.var("rto_ms"))],
                        ["L4.TCP"],
                    ))
                    transitions.append(B.rule(
                        f"TCP.EST_ACK_PEND_DLY_{fin_tag}", "ESTABLISHED", nxt_st, "net.seg",
                        B.and_(in_ord, fin_cond, B.not_(fast_rtx), B.not_(can_tx), ack_needed, has_unacked_post, B.not_(imm_ack_est), B.ge_(B.var("cfg_delack_ms"), 1)),
                        [set_rx_hit, rx_emit, *eof_acts, *rx_update_acts, *tx_ack_state_acts,
                         set_nxt_nopump, B.act_set("ack_pending", True), B.act_arm("delack_timer", B.var("cfg_delack_ms")), B.act_arm("rtx_timer", B.var("rto_ms"))],
                        ["L4.TCP"],
                    ))
                    transitions.append(B.rule(
                        f"TCP.EST_ACK_IDLE_{fin_tag}", "ESTABLISHED", nxt_st, "net.seg",
                        B.and_(in_ord, fin_cond, B.not_(fast_rtx), B.not_(can_tx), ack_needed, B.not_(has_unacked_post), imm_ack_est),
                        [set_rx_hit, rx_emit, *eof_acts, *rx_update_acts, *tx_ack_state_acts,
                         set_nxt_nopump, *clear_delack, post_ack_seg, B.act_cancel("rtx_timer")],
                        ["L4.TCP"],
                    ))
                    transitions.append(B.rule(
                        f"TCP.EST_ACK_IDLE_DLY_{fin_tag}", "ESTABLISHED", nxt_st, "net.seg",
                        B.and_(in_ord, fin_cond, B.not_(fast_rtx), B.not_(can_tx), ack_needed, B.not_(has_unacked_post), B.not_(imm_ack_est), B.ge_(B.var("cfg_delack_ms"), 1)),
                        [set_rx_hit, rx_emit, *eof_acts, *rx_update_acts, *tx_ack_state_acts,
                         set_nxt_nopump, B.act_set("ack_pending", True), B.act_arm("delack_timer", B.var("cfg_delack_ms")), B.act_cancel("rtx_timer")],
                        ["L4.TCP"],
                    ))
                else:
                    transitions.append(B.rule(
                        f"TCP.EST_ACK_PEND_{fin_tag}", "ESTABLISHED", nxt_st, "net.seg",
                        B.and_(in_ord, fin_cond, B.not_(fast_rtx), B.not_(can_tx), ack_needed, has_unacked_post),
                        [set_rx_hit, rx_emit, *eof_acts, *rx_update_acts, *tx_ack_state_acts,
                         set_nxt_nopump, *clear_delack, post_ack_seg, B.act_arm("rtx_timer", B.var("rto_ms"))],
                        ["L4.TCP"],
                    ))
                    transitions.append(B.rule(
                        f"TCP.EST_ACK_IDLE_{fin_tag}", "ESTABLISHED", nxt_st, "net.seg",
                        B.and_(in_ord, fin_cond, B.not_(fast_rtx), B.not_(can_tx), ack_needed, B.not_(has_unacked_post)),
                        [set_rx_hit, rx_emit, *eof_acts, *rx_update_acts, *tx_ack_state_acts,
                         set_nxt_nopump, *clear_delack, post_ack_seg, B.act_cancel("rtx_timer")],
                        ["L4.TCP"],
                    ))
            transitions.append(B.rule(
                "TCP.EST_QUIET_PEND", "ESTABLISHED", "ESTABLISHED", "net.seg",
                B.and_(in_ord, B.not_(fast_rtx), B.not_(can_tx), B.not_(ack_needed), has_unacked_post),
                [set_rx_hit, *rx_update_acts, *tx_ack_state_acts, set_nxt_nopump, B.act_arm("rtx_timer", B.var("rto_ms"))],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.EST_QUIET_IDLE", "ESTABLISHED", "ESTABLISHED", "net.seg",
                B.and_(in_ord, B.not_(fast_rtx), B.not_(can_tx), B.not_(ack_needed), B.not_(has_unacked_post)),
                [set_rx_hit, *rx_update_acts, *tx_ack_state_acts, set_nxt_nopump, B.act_cancel("rtx_timer")],
                ["L4.TCP"],
            ))
        elif st == "CLOSE_WAIT":
            transitions.append(B.rule(
                "TCP.CW_PUMP", "CLOSE_WAIT", "CLOSE_WAIT", "net.seg",
                B.and_(in_ord, can_tx),
                [set_rx_hit, *tx_ack_state_acts, *clear_delack, post_pump_seg, set_nxt_pump, B.act_arm("rtx_timer", B.var("rto_ms"))],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.CW_PEND", "CLOSE_WAIT", "CLOSE_WAIT", "net.seg",
                B.and_(in_ord, B.not_(can_tx), has_unacked_post),
                [set_rx_hit, *tx_ack_state_acts, set_nxt_nopump, B.act_arm("rtx_timer", B.var("rto_ms"))],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.CW_IDLE", "CLOSE_WAIT", "CLOSE_WAIT", "net.seg",
                B.and_(in_ord, B.not_(can_tx), B.not_(has_unacked_post)),
                [set_rx_hit, *tx_ack_state_acts, set_nxt_nopump, B.act_cancel("rtx_timer")],
                ["L4.TCP"],
            ))
        elif st == "FIN_WAIT_1":
            rx_emit = B.act_emit("tcp_rx_data", data=combined_rx)

            transitions.append(B.rule(
                "TCP.FW1_STAY_PUMP", "FIN_WAIT_1", "FIN_WAIT_1", "net.seg",
                B.and_(in_ord, B.not_(fin_acked_now), B.not_(got_fin), can_tx),
                [set_rx_hit, rx_emit, *rx_update_acts, *tx_ack_state_acts, *clear_delack,
                 post_pump_seg, set_nxt_pump, B.act_arm("rtx_timer", B.var("rto_ms"))],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.FW1_STAY_ACK", "FIN_WAIT_1", "FIN_WAIT_1", "net.seg",
                B.and_(in_ord, B.not_(fin_acked_now), B.not_(got_fin), B.not_(can_tx), B.gt_(total_rx, 0)),
                [set_rx_hit, rx_emit, *rx_update_acts, *tx_ack_state_acts, *clear_delack,
                 set_nxt_nopump, post_ack_seg, B.act_arm("rtx_timer", B.var("rto_ms"))],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.FW1_STAY_QUIET", "FIN_WAIT_1", "FIN_WAIT_1", "net.seg",
                B.and_(in_ord, B.not_(fin_acked_now), B.not_(got_fin), B.not_(can_tx), B.eq_(total_rx, 0)),
                [set_rx_hit, *rx_update_acts, *tx_ack_state_acts, set_nxt_nopump, B.act_arm("rtx_timer", B.var("rto_ms"))],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.FW1_CLOSING_PUMP", "FIN_WAIT_1", "CLOSING", "net.seg",
                B.and_(in_ord, B.not_(fin_acked_now), got_fin, can_tx),
                [set_rx_hit, rx_emit, B.act_emit("peer_eof"), *rx_update_acts, *tx_ack_state_acts, *clear_delack,
                 post_pump_seg, set_nxt_pump, B.act_arm("rtx_timer", B.var("rto_ms"))],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.FW1_CLOSING_ACK", "FIN_WAIT_1", "CLOSING", "net.seg",
                B.and_(in_ord, B.not_(fin_acked_now), got_fin, B.not_(can_tx)),
                [set_rx_hit, rx_emit, B.act_emit("peer_eof"), *rx_update_acts, *tx_ack_state_acts, *clear_delack,
                 set_nxt_nopump, post_ack_seg, B.act_arm("rtx_timer", B.var("rto_ms"))],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.FW1_TO_FW2_ACK", "FIN_WAIT_1", "FIN_WAIT_2", "net.seg",
                B.and_(in_ord, fin_acked_now, B.not_(got_fin), B.gt_(total_rx, 0)),
                [set_rx_hit, rx_emit, *rx_update_acts, *tx_ack_state_acts, *clear_delack,
                 set_nxt_nopump, post_ack_seg, B.act_cancel("rtx_timer")],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.FW1_TO_FW2_QUIET", "FIN_WAIT_1", "FIN_WAIT_2", "net.seg",
                B.and_(in_ord, fin_acked_now, B.not_(got_fin), B.eq_(total_rx, 0)),
                [set_rx_hit, *rx_update_acts, *tx_ack_state_acts, set_nxt_nopump, B.act_cancel("rtx_timer")],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.FW1_TO_TW", "FIN_WAIT_1", "TIME_WAIT", "net.seg",
                B.and_(in_ord, fin_acked_now, got_fin),
                [set_rx_hit, rx_emit, B.act_emit("peer_eof"), *rx_update_acts, *tx_ack_state_acts, *clear_delack,
                 set_nxt_nopump, post_ack_seg, B.act_cancel("rtx_timer"), B.act_arm("tw_timer", 2000)],
                ["L4.TCP"],
            ))
        elif st == "FIN_WAIT_2":
            rx_emit = B.act_emit("tcp_rx_data", data=combined_rx)
            transitions.append(B.rule(
                "TCP.FW2_STAY_ACK", "FIN_WAIT_2", "FIN_WAIT_2", "net.seg",
                B.and_(in_ord, B.not_(got_fin), B.gt_(total_rx, 0)),
                [set_rx_hit, rx_emit, *rx_update_acts, *clear_delack, post_ack_seg],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.FW2_STAY_QUIET", "FIN_WAIT_2", "FIN_WAIT_2", "net.seg",
                B.and_(in_ord, B.not_(got_fin), B.eq_(total_rx, 0)),
                [set_rx_hit, *rx_update_acts],
                ["L4.TCP"],
            ))
            transitions.append(B.rule(
                "TCP.FW2_TO_TW", "FIN_WAIT_2", "TIME_WAIT", "net.seg",
                B.and_(in_ord, got_fin),
                [set_rx_hit, rx_emit, B.act_emit("peer_eof"), *rx_update_acts, *clear_delack, post_ack_seg, B.act_arm("tw_timer", 2000)],
                ["L4.TCP"],
            ))
        elif st == "CLOSING":
            transitions.append(B.rule("TCP.CLOSING_ACK", "CLOSING", "TIME_WAIT", "net.seg",
                                      B.and_(in_ord, fin_acked_now),
                                      [B.act_cancel("rtx_timer"), B.act_set("fin_queued", False),
                                       B.act_set("snd_una", new_una), B.act_arm("tw_timer", 2000)], ["L4.TCP"]))
            transitions.append(B.rule("TCP.CLOSING_PUMP", "CLOSING", "CLOSING", "net.seg",
                                      B.and_(in_ord, B.not_(fin_acked_now), can_tx),
                                      [set_rx_hit, *tx_ack_state_acts, *clear_delack,
                                       post_pump_seg, set_nxt_pump, B.act_arm("rtx_timer", B.var("rto_ms"))], ["L4.TCP"]))
            transitions.append(B.rule("TCP.CLOSING_STAY", "CLOSING", "CLOSING", "net.seg",
                                      B.and_(in_ord, B.not_(fin_acked_now), B.not_(can_tx)),
                                      [set_rx_hit, *tx_ack_state_acts, set_nxt_nopump], ["L4.TCP"]))
        elif st == "LAST_ACK":
            transitions.append(B.rule("TCP.LAST_ACK_DONE", "LAST_ACK", "CLOSED", "net.seg",
                                      B.and_(in_ord, fin_acked_now),
                                      [*rst_reset, B.act_emit("closed", reason=0)], ["L4.TCP"]))
            transitions.append(B.rule("TCP.LAST_ACK_PUMP", "LAST_ACK", "LAST_ACK", "net.seg",
                                      B.and_(in_ord, B.not_(fin_acked_now), can_tx),
                                      [set_rx_hit, *tx_ack_state_acts, *clear_delack,
                                       post_pump_seg, set_nxt_pump, B.act_arm("rtx_timer", B.var("rto_ms"))], ["L4.TCP"]))
            transitions.append(B.rule("TCP.LAST_ACK_WAIT", "LAST_ACK", "LAST_ACK", "net.seg",
                                      B.and_(in_ord, B.not_(fin_acked_now), B.not_(can_tx)),
                                      [set_rx_hit, *tx_ack_state_acts, set_nxt_nopump], ["L4.TCP"]))

        # Out-of-order (4-slot sorted packed buffer) & duplicate segment handling
        if st in ("ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2"):
            ooo_cond = B.and_(
                B.not_(B.ev("is_rst")), B.not_(B.ev("is_syn")),
                B.seq_gt_(B.ev("seq"), B.var("rcv_nxt")),
                B.gt_(B.b_len(B.ev("data")), 0),
                B.le_(B.b_len(B.ev("data")), 1460),
            )
            # _rx_hit: 0=put/repl slot1, 1=ins slot1(shift 1->2->3->4),
            #          2=put/repl slot2, 3=ins slot2(shift 2->3->4),
            #          4=put/repl slot3, 5=ins slot3(shift 3->4), 6=put slot4
            ooo_mode = B.ite_(
                B.or_(B.not_(B.var("ooo_valid")), B.eq_(B.ev("seq"), B.var("ooo_seq"))), 0,
                B.ite_(B.seq_lt_(B.ev("seq"), B.var("ooo_seq")), 1,
                B.ite_(B.or_(B.not_(B.var("ooo2_valid")), B.eq_(B.ev("seq"), B.var("ooo2_seq"))), 2,
                B.ite_(B.seq_lt_(B.ev("seq"), B.var("ooo2_seq")), 3,
                B.ite_(B.or_(B.not_(B.var("ooo3_valid")), B.eq_(B.ev("seq"), B.var("ooo3_seq"))), 4,
                B.ite_(B.seq_lt_(B.ev("seq"), B.var("ooo3_seq")), 5, 6)))))
            )
            ooo_m = B.var("_rx_hit")
            ooo_dupack_opts = B.b_concat(ts_opt_expr, sack_opt_expr)
            # Update slots 4 -> 3 -> 2 -> 1 in reverse order so prior slot values stay intact!
            transitions.append(B.rule(
                f"TCP.OOO_{st}", st, st, "net.seg", ooo_cond,
                [B.act_set("ts_clock", B.min_(1000000000, B.add_(B.var("ts_clock"), 10))),
                 B.act_set("ts_recent", B.ite_(B.and_(B.var("ts_enabled"), B.ev("has_ts")), B.ev("ts_val"), B.var("ts_recent"))),
                 B.act_set("_rx_hit", ooo_mode),
                 B.act_set("ooo4_buf", B.ite_(
                     B.or_(B.eq_(ooo_m, 1), B.eq_(ooo_m, 3), B.eq_(ooo_m, 5)), B.b_slice(B.var("ooo3_buf"), 0, 1460),
                     B.ite_(B.eq_(ooo_m, 6), B.b_slice(B.ev("data"), 0, 1460), B.b_slice(B.var("ooo4_buf"), 0, 1460)),
                 )),
                 B.act_set("ooo4_seq", B.ite_(
                     B.or_(B.eq_(ooo_m, 1), B.eq_(ooo_m, 3), B.eq_(ooo_m, 5)), B.var("ooo3_seq"),
                     B.ite_(B.eq_(ooo_m, 6), B.ev("seq"), B.var("ooo4_seq")),
                 )),
                 B.act_set("ooo4_has_fin", B.ite_(
                     B.or_(B.eq_(ooo_m, 1), B.eq_(ooo_m, 3), B.eq_(ooo_m, 5)), B.var("ooo3_has_fin"),
                     B.ite_(B.eq_(ooo_m, 6), B.ev("is_fin"), B.var("ooo4_has_fin")),
                 )),
                 B.act_set("ooo4_valid", B.ite_(
                     B.or_(B.eq_(ooo_m, 1), B.eq_(ooo_m, 3), B.eq_(ooo_m, 5)), B.var("ooo3_valid"),
                     B.ite_(B.eq_(ooo_m, 6), True, B.var("ooo4_valid")),
                 )),
                 B.act_set("ooo3_buf", B.ite_(
                     B.or_(B.eq_(ooo_m, 1), B.eq_(ooo_m, 3)), B.b_slice(B.var("ooo2_buf"), 0, 1460),
                     B.ite_(B.or_(B.eq_(ooo_m, 4), B.eq_(ooo_m, 5)), B.b_slice(B.ev("data"), 0, 1460), B.b_slice(B.var("ooo3_buf"), 0, 1460)),
                 )),
                 B.act_set("ooo3_seq", B.ite_(
                     B.or_(B.eq_(ooo_m, 1), B.eq_(ooo_m, 3)), B.var("ooo2_seq"),
                     B.ite_(B.or_(B.eq_(ooo_m, 4), B.eq_(ooo_m, 5)), B.ev("seq"), B.var("ooo3_seq")),
                 )),
                 B.act_set("ooo3_has_fin", B.ite_(
                     B.or_(B.eq_(ooo_m, 1), B.eq_(ooo_m, 3)), B.var("ooo2_has_fin"),
                     B.ite_(B.or_(B.eq_(ooo_m, 4), B.eq_(ooo_m, 5)), B.ev("is_fin"), B.var("ooo3_has_fin")),
                 )),
                 B.act_set("ooo3_valid", B.ite_(
                     B.or_(B.eq_(ooo_m, 1), B.eq_(ooo_m, 3)), B.var("ooo2_valid"),
                     B.ite_(B.or_(B.eq_(ooo_m, 4), B.eq_(ooo_m, 5)), True, B.var("ooo3_valid")),
                 )),
                 B.act_set("ooo2_buf", B.ite_(
                     B.eq_(ooo_m, 1), B.b_slice(B.var("ooo_buf"), 0, 1460),
                     B.ite_(B.or_(B.eq_(ooo_m, 2), B.eq_(ooo_m, 3)), B.b_slice(B.ev("data"), 0, 1460), B.b_slice(B.var("ooo2_buf"), 0, 1460)),
                 )),
                 B.act_set("ooo2_seq", B.ite_(
                     B.eq_(ooo_m, 1), B.var("ooo_seq"),
                     B.ite_(B.or_(B.eq_(ooo_m, 2), B.eq_(ooo_m, 3)), B.ev("seq"), B.var("ooo2_seq")),
                 )),
                 B.act_set("ooo2_has_fin", B.ite_(
                     B.eq_(ooo_m, 1), B.var("ooo_has_fin"),
                     B.ite_(B.or_(B.eq_(ooo_m, 2), B.eq_(ooo_m, 3)), B.ev("is_fin"), B.var("ooo2_has_fin")),
                 )),
                 B.act_set("ooo2_valid", B.ite_(
                     B.eq_(ooo_m, 1), B.var("ooo_valid"),
                     B.ite_(B.or_(B.eq_(ooo_m, 2), B.eq_(ooo_m, 3)), True, B.var("ooo2_valid")),
                 )),
                 B.act_set("ooo_buf", B.ite_(B.le_(ooo_m, 1), B.b_slice(B.ev("data"), 0, 1460), B.b_slice(B.var("ooo_buf"), 0, 1460))),
                 B.act_set("ooo_seq", B.ite_(B.le_(ooo_m, 1), B.ev("seq"), B.var("ooo_seq"))),
                 B.act_set("ooo_has_fin", B.ite_(B.le_(ooo_m, 1), B.ev("is_fin"), B.var("ooo_has_fin"))),
                 B.act_set("ooo_valid", B.ite_(B.le_(ooo_m, 1), True, B.var("ooo_valid"))),
                 *clear_delack,
                 tx_seg_opts(B.var("snd_nxt"), B.var("rcv_nxt"), 16, adv_wnd(B.var("rcv_wnd"), B.var("ws_enabled")), ooo_dupack_opts, B.bytes_lit([]))],
                ["L4.TCP"],
            ))
            old_dup_cond = B.and_(
                B.not_(B.ev("is_rst")), B.not_(B.ev("is_syn")),
                B.ne_(B.ev("seq"), B.var("rcv_nxt")), B.not_(ooo_cond),
            )
            transitions.append(B.rule(
                f"TCP.OLD_{st}", st, st, "net.seg", old_dup_cond,
                [B.act_set("ts_clock", B.min_(1000000000, B.add_(B.var("ts_clock"), 10))),
                 B.act_set("ts_recent", B.ite_(B.and_(B.var("ts_enabled"), B.ev("has_ts")), B.ev("ts_val"), B.var("ts_recent"))),
                 *clear_delack,
                 tx_seg_opts(B.var("snd_nxt"), B.var("rcv_nxt"), 16, adv_wnd(B.var("rcv_wnd"), B.var("ws_enabled")), ooo_dupack_opts, B.bytes_lit([]))],
                ["L4.TCP"],
            ))
        else:
            transitions.append(B.rule(
                f"TCP.UNEXP_{st}", st, st, "net.seg",
                B.and_(B.not_(B.ev("is_rst")), B.not_(B.ev("is_syn")), B.ne_(B.ev("seq"), B.var("rcv_nxt"))),
                [], ["L4.TCP"],
            ))

    transitions.append(B.rule(
        "TCP.SYN_SENT_OTHER", "SYN_SENT", "SYN_SENT", "net.seg",
        B.and_(B.not_(B.ev("is_rst")),
               B.not_(B.and_(B.ev("is_syn"), B.not_(B.ev("is_ack")))),
               B.not_(B.and_(B.ev("is_syn"), B.ev("is_ack"), B.eq_(B.ev("ack"), B.var("snd_nxt"))))),
        [], ["L4.TCP"],
    ))
    transitions.append(B.rule("TCP.SYN_RCVD_OTHER", "SYN_RCVD", "SYN_RCVD", "net.seg",
                              B.and_(B.not_(B.ev("is_rst")), B.not_(B.and_(B.ev("is_ack"), B.eq_(B.ev("ack"), B.var("snd_nxt"))))),
                              [], ["L4.TCP"]))
    transitions.append(B.rule("TCP.TW_SEG_FIN", "TIME_WAIT", "TIME_WAIT", "net.seg",
                              B.and_(B.not_(B.ev("is_rst")), B.ev("is_fin")),
                              [tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 16, B.var("rcv_wnd"), None, B.bytes_lit([]))],
                              ["L4.TCP"]))
    transitions.append(B.rule("TCP.TW_SEG_OTHER", "TIME_WAIT", "TIME_WAIT", "net.seg",
                              B.and_(B.not_(B.ev("is_rst")), B.not_(B.ev("is_fin"))),
                              [], ["L4.TCP"]))

    # app.send, app.pump, app.recved, app.close, app.abort (with Nagle RFC 896)
    for st in ("ESTABLISHED", "CLOSE_WAIT"):
        sbuf_next = B.b_concat(B.var("snd_buf"), B.ev("data"))
        sbuf_next_len = B.add_(B.b_len(B.var("snd_buf")), B.b_len(B.ev("data")))
        u_off = B.seq_dist_(B.var("snd_una"), B.var("snd_nxt"))
        ew = B.min_(B.var("snd_wnd"), B.var("cwnd"))
        avail_w = B.sub_(ew, u_off)
        unsent_s = B.sub_(sbuf_next_len, u_off)
        nagle_send_ok = B.or_(B.var("nodelay"), B.eq_(u_off, 0), B.ge_(B.min_(avail_w, unsent_s), seg_mss))
        can_tx = B.and_(B.gt_(sbuf_next_len, u_off), B.lt_(u_off, ew), nagle_send_ok)
        c_len = B.min_(seg_mss, B.min_(avail_w, unsent_s))
        c_bytes = B.b_slice(sbuf_next, u_off, c_len)
        nxt1 = B.seq_add_(B.var("snd_nxt"), c_len)
        fit_nonempty = B.and_(B.gt_(B.b_len(B.ev("data")), 0),
                              B.le_(sbuf_next_len, B.var("cfg_snd_buf_max")))
        transitions.append(B.rule(
            f"TCP.SEND_EMPTY_{st}", st, st, "app.send",
            B.eq_(B.b_len(B.ev("data")), 0), [], ["L4.TCP"],
        ))
        c_len_post = B.min_(seg_mss, B.min_(avail_w, B.sub_(B.b_len(B.var("snd_buf")), u_off)))
        c_bytes_post = B.b_slice(B.var("snd_buf"), u_off, c_len_post)
        nxt1_post = B.seq_add_(B.var("snd_nxt"), c_len_post)
        transitions.append(B.rule(
            f"TCP.SEND_NOW_{st}", st, st, "app.send",
            B.and_(fit_nonempty, can_tx),
            [B.act_cancel("delack_timer"), B.act_set("ack_pending", False),
             B.act_set("snd_buf", B.b_slice(sbuf_next, 0, 32768)),
             B.act_set("snd_lbb", B.seq_add_(B.var("snd_lbb"), B.b_len(B.ev("data")))),
             tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 24, B.var("rcv_wnd"), None, c_bytes_post),
             B.act_set("snd_nxt", nxt1_post),
             B.act_arm("rtx_timer", B.var("rto_ms"))],
            ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.SEND_ZWP_{st}", st, st, "app.send",
            B.and_(fit_nonempty, B.not_(can_tx), B.eq_(B.var("snd_wnd"), 0)),
            [B.act_set("snd_buf", B.b_slice(sbuf_next, 0, 32768)),
             B.act_set("snd_lbb", B.seq_add_(B.var("snd_lbb"), B.b_len(B.ev("data")))),
             B.act_arm("rtx_timer", 250)],
            ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.SEND_BUF_{st}", st, st, "app.send",
            B.and_(fit_nonempty, B.not_(can_tx), B.ne_(B.var("snd_wnd"), 0)),
            [B.act_set("snd_buf", B.b_slice(sbuf_next, 0, 32768)),
             B.act_set("snd_lbb", B.seq_add_(B.var("snd_lbb"), B.b_len(B.ev("data")))),
             B.act_arm("rtx_timer", B.var("rto_ms"))],
            ["L4.TCP"],
        ))
        unsent_p = B.sub_(B.b_len(B.var("snd_buf")), u_off)
        nagle_pump_ok = B.or_(B.var("nodelay"), B.eq_(u_off, 0), B.ge_(B.min_(avail_w, unsent_p), seg_mss))
        p_len = B.min_(seg_mss, B.min_(avail_w, unsent_p))
        transitions.append(B.rule(
            f"TCP.PUMP_{st}", st, st, "app.pump",
            B.and_(B.gt_(B.b_len(B.var("snd_buf")), u_off), B.lt_(u_off, ew), nagle_pump_ok),
            [B.act_cancel("delack_timer"), B.act_set("ack_pending", False),
             tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 24, B.var("rcv_wnd"), None, B.b_slice(B.var("snd_buf"), u_off, p_len)),
             B.act_set("snd_nxt", B.seq_add_(B.var("snd_nxt"), p_len)),
             B.act_arm("rtx_timer", B.var("rto_ms"))],
            ["L4.TCP"],
        ))

    for st in ("ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2"):
        new_w = B.min_(B.var("cfg_rcv_wnd_max"), B.add_(B.var("rcv_wnd"), B.ev("len")))
        w_upd = B.or_(
            B.and_(B.lt_(B.var("rcv_wnd"), B.var("mss")), B.ge_(new_w, B.var("mss"))),
            B.and_(
                B.ge_(B.sub_(new_w, B.var("rcv_wnd")), B.mul_(B.var("mss"), 2)),
                B.le_(B.mul_(B.var("rcv_wnd"), 2), B.var("cfg_rcv_wnd_max")),
            ),
        )
        transitions.append(B.rule(
            f"TCP.RECVED_UPD_{st}", st, st, "app.recved", B.and_(B.ge_(B.ev("len"), 0), w_upd),
            [B.act_cancel("delack_timer"), B.act_set("ack_pending", False),
             B.act_set("rcv_wnd", new_w),
             tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 16, new_w, None, B.bytes_lit([]))],
            ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.RECVED_QUIET_{st}", st, st, "app.recved", B.and_(B.ge_(B.ev("len"), 0), B.not_(w_upd)),
            [B.act_set("rcv_wnd", new_w)],
            ["L4.TCP"],
        ))

    # app.close & app.abort
    transitions.append(B.rule("TCP.CLOSE_LISTEN", "LISTEN", "CLOSED", "app.close", True, rst_reset, ["L4.TCP"]))
    transitions.append(B.rule("TCP.CLOSE_SYN_SENT", "SYN_SENT", "CLOSED", "app.close", True, rst_reset, ["L4.TCP"]))
    transitions.append(B.rule("TCP.CLOSE_SYN_RCVD", "SYN_RCVD", "CLOSED", "app.close", True, rst_reset, ["L4.TCP"]))
    close_u_off = B.min_(B.b_len(B.var("snd_buf")), B.seq_dist_(B.var("snd_una"), B.var("snd_nxt")))
    close_unsent = B.max_(0, B.sub_(B.b_len(B.var("snd_buf")), close_u_off))
    close_ew = B.min_(B.var("snd_wnd"), B.var("cwnd"))
    close_avail = B.max_(0, B.sub_(close_ew, close_u_off))
    close_max_seg = B.min_(seg_mss, close_avail)
    close_can_fin = B.le_(close_unsent, close_max_seg)
    for close_tag, close_src, close_dst in (("EST", "ESTABLISHED", "FIN_WAIT_1"), ("CW", "CLOSE_WAIT", "LAST_ACK")):
        close_base = [
            B.act_cancel("keepalive_timer"), B.act_cancel("delack_timer"), B.act_set("ack_pending", False),
            B.act_set("fin_queued", True),
            B.act_set("snd_lbb", B.seq_add_(B.var("snd_lbb"), 1)),
            B.act_arm("rtx_timer", B.var("rto_ms")),
        ]
        transitions.append(B.rule(
            f"TCP.CLOSE_{close_tag}_FIN", close_src, close_dst, "app.close", close_can_fin,
            [*close_base,
             tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), B.ite_(B.gt_(close_unsent, 0), 25, 17),
                    B.var("rcv_wnd"), None, B.b_slice(B.var("snd_buf"), close_u_off, close_unsent)),
             B.act_set("snd_nxt", B.seq_add_(B.var("snd_nxt"), B.add_(close_unsent, 1)))],
            ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.CLOSE_{close_tag}_FLUSH", close_src, close_dst, "app.close",
            B.and_(B.not_(close_can_fin), B.gt_(close_max_seg, 0)),
            [*close_base,
             tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 24,
                    B.var("rcv_wnd"), None, B.b_slice(B.var("snd_buf"), close_u_off, close_max_seg)),
             B.act_set("snd_nxt", B.seq_add_(B.var("snd_nxt"), close_max_seg))],
            ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.CLOSE_{close_tag}_WAIT", close_src, close_dst, "app.close",
            B.and_(B.not_(close_can_fin), B.le_(close_max_seg, 0)),
            close_base, ["L4.TCP"],
        ))
    for st in ("FIN_WAIT_1", "FIN_WAIT_2", "CLOSING", "LAST_ACK", "TIME_WAIT"):
        transitions.append(B.rule(f"TCP.ABORT_{st}", st, "CLOSED", "app.abort", True,
                                  [*rst_reset, B.act_emit("closed", reason=1)], ["L4.TCP"]))
    transitions.append(B.rule("TCP.ABORT_EST", "ESTABLISHED", "CLOSED", "app.abort", True,
                              [tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 20, 0, None, B.bytes_lit([])),
                               *rst_reset, B.act_emit("closed", reason=1)], ["L4.TCP"]))

    # app.setopt across all 11 states (1=SO_KEEPALIVE, 2=TCP_NODELAY, 3=BACKLOG, 4=IPV6_V6ONLY, 5=KEEPIDLE_MS, 6=KEEPINTVL_MS, 7=KEEPCNT, 8=CFG_RCV_WND_MAX, 9=CFG_SND_BUF_MAX, 10=CFG_DELACK_MS)
    oid = B.ev("opt_id")
    oval = B.ev("opt_val")
    for st in states:
        setopt_acts = [
            B.act_set("ka_enabled", B.ite_(B.eq_(oid, 1), B.ne_(oval, 0), B.var("ka_enabled"))),
            B.act_set("ka_sent", B.ite_(B.eq_(oid, 1), 0, B.var("ka_sent"))),
            B.act_set("nodelay", B.ite_(B.eq_(oid, 2), B.ne_(oval, 0), B.var("nodelay"))),
            B.act_set("listen_backlog", B.ite_(B.eq_(oid, 3), B.clamp_(oval, 1, 16), B.var("listen_backlog"))),
            B.act_set("v6only", B.ite_(B.eq_(oid, 4), B.ite_(B.ne_(oval, 0), 1, 0), B.var("v6only"))),
            B.act_set("ka_idle_ms", B.ite_(B.eq_(oid, 5), B.clamp_(oval, 100, 86400000), B.var("ka_idle_ms"))),
            B.act_set("ka_intvl_ms", B.ite_(B.eq_(oid, 6), B.clamp_(oval, 50, 3600000), B.var("ka_intvl_ms"))),
            B.act_set("ka_probes", B.ite_(B.eq_(oid, 7), B.clamp_(oval, 1, 20), B.var("ka_probes"))),
            B.act_set("cfg_rcv_wnd_max", B.ite_(B.eq_(oid, 8), B.clamp_(oval, 1460, 32768), B.var("cfg_rcv_wnd_max"))),
            B.act_set("cfg_snd_buf_max", B.ite_(B.eq_(oid, 9), B.clamp_(oval, 1460, 32768), B.var("cfg_snd_buf_max"))),
            B.act_set("cfg_delack_ms", B.ite_(B.eq_(oid, 10), B.clamp_(oval, 0, 500), B.var("cfg_delack_ms"))),
        ]
        if st in ("ESTABLISHED", "CLOSE_WAIT"):
            transitions.append(B.rule(
                f"TCP.SETOPT_KA_ON_{st}", st, st, "app.setopt",
                B.and_(B.eq_(oid, 1), B.ne_(oval, 0)),
                [*setopt_acts, B.act_arm("keepalive_timer", B.var("ka_idle_ms"))], ["L4.TCP"],
            ))
            transitions.append(B.rule(
                f"TCP.SETOPT_KA_OFF_{st}", st, st, "app.setopt",
                B.and_(B.eq_(oid, 1), B.eq_(oval, 0)),
                [*setopt_acts, B.act_cancel("keepalive_timer")], ["L4.TCP"],
            ))
            transitions.append(B.rule(
                f"TCP.SETOPT_OTHER_{st}", st, st, "app.setopt",
                B.ne_(oid, 1), setopt_acts, ["L4.TCP"],
            ))
        else:
            transitions.append(B.rule(f"TCP.SETOPT_{st}", st, st, "app.setopt", True, setopt_acts, ["L4.TCP"]))

    # Timers (preserving exact tmr.rtx guards for StackCert.lean isTcpRtxCover)
    transitions.append(B.rule(
        "TCP.RTX_SYN", "SYN_SENT", "SYN_SENT", "tmr.rtx", B.lt_(B.var("retries"), 8),
        [B.act_set("retries", B.add_(B.var("retries"), 1)),
         B.act_set("rto_ms", B.min_(60000, B.mul_(B.var("rto_ms"), 2))),
         B.act_arm("rtx_timer", B.var("rto_ms")),
         tx_seg_opts(B.var("snd_una"), B.seq_lit(0), 2, B.var("rcv_wnd"), syn_full_opts, B.bytes_lit([]))],
        ["L4.TCP"],
    ))
    transitions.append(B.rule(
        "TCP.RTX_SYNACK", "SYN_RCVD", "SYN_RCVD", "tmr.rtx", B.lt_(B.var("retries"), 8),
        [B.act_set("retries", B.add_(B.var("retries"), 1)),
         B.act_set("rto_ms", B.min_(60000, B.mul_(B.var("rto_ms"), 2))),
         B.act_arm("rtx_timer", B.var("rto_ms")),
         tx_seg_opts(B.var("snd_una"), B.var("rcv_nxt"), 18, B.var("rcv_wnd"), synack_dyn_opts, B.bytes_lit([]))],
        ["L4.TCP"],
    ))
    for st in ("ESTABLISHED", "FIN_WAIT_1", "CLOSING", "LAST_ACK"):
        zwp_cond = B.and_(B.eq_(B.var("snd_wnd"), 0), B.gt_(B.b_len(B.var("snd_buf")), 0))
        transitions.append(B.rule(
            f"TCP.RTX_ZWP_{st}", st, st, "tmr.rtx", zwp_cond,
            [B.act_arm("rtx_timer", 250),
             tx_seg(B.var("snd_una"), B.var("rcv_nxt"), 24, B.var("rcv_wnd"), None, B.b_slice(B.var("snd_buf"), 0, 1))],
            ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.RTX_DATA_{st}", st, st, "tmr.rtx",
            B.and_(B.not_(zwp_cond), B.lt_(B.var("retries"), 8), B.gt_(B.b_len(B.var("snd_buf")), 0)),
            [B.act_set("retries", B.add_(B.var("retries"), 1)),
             B.act_set("rto_ms", B.min_(60000, B.mul_(B.var("rto_ms"), 2))),
             B.act_set("ssthresh", B.max_(B.clamp_(u32_div2(B.var("cwnd")), 512, 262144), B.mul_(seg_mss, 2))),
             B.act_set("cwnd", seg_mss),
             B.act_set("ca_bytes", 0),
             B.act_set("in_recovery", False),
             B.act_set("dupacks", 0),
             B.act_arm("rtx_timer", B.var("rto_ms")),
             tx_seg(B.var("snd_una"), B.var("rcv_nxt"), 24, B.var("rcv_wnd"), None,
                    B.b_slice(B.var("snd_buf"), 0, B.min_(seg_mss, B.b_len(B.var("snd_buf")))))],
            ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.RTX_FIN_{st}", st, st, "tmr.rtx",
            B.and_(B.lt_(B.var("retries"), 8), B.eq_(B.b_len(B.var("snd_buf")), 0), B.var("fin_queued")),
            [B.act_set("retries", B.add_(B.var("retries"), 1)),
             B.act_set("rto_ms", B.min_(60000, B.mul_(B.var("rto_ms"), 2))),
             B.act_arm("rtx_timer", B.var("rto_ms")),
             tx_seg(B.var("snd_una"), B.var("rcv_nxt"), 17, B.var("rcv_wnd"), None, B.bytes_lit([]))],
            ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.RTX_IDLE_{st}", st, st, "tmr.rtx",
            B.and_(B.lt_(B.var("retries"), 8), B.eq_(B.b_len(B.var("snd_buf")), 0), B.not_(B.var("fin_queued"))),
            [], ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.RTX_DROP_{st}", st, "CLOSED", "tmr.rtx",
            B.and_(B.not_(zwp_cond), B.ge_(B.var("retries"), 8)),
            [tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 20, 0, None, B.bytes_lit([])),
             *rst_reset, B.act_emit("closed", reason=2)],
            ["L4.TCP"],
        ))
    transitions.append(B.rule("TCP.RTX_DROP_SYNSENT", "SYN_SENT", "CLOSED", "tmr.rtx", B.ge_(B.var("retries"), 8),
                              [*rst_reset, B.act_emit("closed", reason=2)], ["L4.TCP"]))
    transitions.append(B.rule("TCP.RTX_DROP_SYNRCVD", "SYN_RCVD", "CLOSED", "tmr.rtx", B.ge_(B.var("retries"), 8),
                              [*rst_reset, B.act_emit("closed", reason=2)], ["L4.TCP"]))
    for st in ("CLOSED", "LISTEN", "FIN_WAIT_2", "CLOSE_WAIT", "TIME_WAIT"):
        transitions.append(B.rule(f"TCP.RTX_NOOP_{st}", st, st, "tmr.rtx", True, [], ["L4.TCP"]))

    transitions.append(B.rule("TCP.PERSIST_ZWP", "ESTABLISHED", "ESTABLISHED", "tmr.persist", True,
                              [B.act_arm("persist_timer", 250),
                               tx_seg(B.seq_add_(B.var("snd_nxt"), -1), B.var("rcv_nxt"), 16, B.var("rcv_wnd"), None, B.bytes_lit([]))],
                              ["L4.TCP"]))
    for st in states:
        if st != "ESTABLISHED":
            transitions.append(B.rule(f"TCP.PERSIST_NOOP_{st}", st, st, "tmr.persist", True, [], ["L4.TCP"]))
    transitions.append(B.rule("TCP.DELACK", "ESTABLISHED", "ESTABLISHED", "tmr.delack", B.var("ack_pending"),
                              [tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 16, B.var("rcv_wnd"), None, B.bytes_lit([])),
                               B.act_set("ack_pending", False)],
                              ["L4.TCP"]))
    transitions.append(B.rule("TCP.DELACK_IDLE", "ESTABLISHED", "ESTABLISHED", "tmr.delack", B.not_(B.var("ack_pending")),
                              [], ["L4.TCP"]))
    for st in states:
        if st != "ESTABLISHED":
            transitions.append(B.rule(f"TCP.DELACK_NOOP_{st}", st, st, "tmr.delack", True, [], ["L4.TCP"]))
    for st in ("ESTABLISHED", "CLOSE_WAIT"):
        ka_ok = B.lt_(B.var("ka_sent"), B.var("ka_probes"))
        transitions.append(B.rule(
            f"TCP.KA_PROBE_{st}", st, st, "tmr.keepalive", ka_ok,
            [tx_seg(B.seq_add_(B.var("snd_una"), -1), B.var("rcv_nxt"), 16, B.var("rcv_wnd"), None, B.bytes_lit([])),
             B.act_set("ka_sent", B.min_(20, B.add_(B.var("ka_sent"), 1))),
             B.act_arm("keepalive_timer", B.var("ka_intvl_ms"))],
            ["L4.TCP"],
        ))
        transitions.append(B.rule(
            f"TCP.KA_DROP_{st}", st, "CLOSED", "tmr.keepalive", B.not_(ka_ok),
            [tx_seg(B.var("snd_nxt"), B.var("rcv_nxt"), 20, 0, None, B.bytes_lit([])),
             *rst_reset, B.act_emit("closed", reason=2)],
            ["L4.TCP"],
        ))
    for st in states:
        if st not in ("ESTABLISHED", "CLOSE_WAIT"):
            transitions.append(B.rule(f"TCP.KA_NOOP_{st}", st, st, "tmr.keepalive", True, [], ["L4.TCP"]))
    transitions.append(B.rule("TCP.TW_EXPIRE", "TIME_WAIT", "CLOSED", "tmr.tw", True,
                              [*rst_reset, B.act_emit("closed", reason=0)], ["L4.TCP"]))
    for st in states:
        if st != "TIME_WAIT":
            transitions.append(B.rule(f"TCP.TW_NOOP_{st}", st, st, "tmr.tw", True, [], ["L4.TCP"]))

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "tcp-connection",
        "scope": {"terminal_states": [], "excluded": []},
        "states": states,
        "initial_state": "CLOSED",
        "requirements": reqs,
        "variables": {
            "local_ip": {"type": "bytes", "initial": []},
            "remote_ip": {"type": "bytes", "initial": []},
            "local_port": {"type": "int", "initial": 0},
            "remote_port": {"type": "int", "initial": 0},
            "parent_slot": {"type": "int", "initial": -1},
            "snd_una": {"type": "seq32", "initial": 0},
            "snd_nxt": {"type": "seq32", "initial": 0},
            "snd_lbb": {"type": "seq32", "initial": 0},
            "rcv_nxt": {"type": "seq32", "initial": 0},
            "iss": {"type": "seq32", "initial": 0},
            "irs": {"type": "seq32", "initial": 0},
            "mss": {"type": "int", "initial": 1460},
            "snd_wnd": {"type": "int", "initial": 8192},
            "rcv_wnd": {"type": "int", "initial": 8192},
            "cwnd": {"type": "int", "initial": 2920},
            "ssthresh": {"type": "int", "initial": 65535},
            "rto_ms": {"type": "int", "initial": 250},
            "retries": {"type": "int", "initial": 0},
            "dupacks": {"type": "int", "initial": 0},
            "ws_enabled": {"type": "bool", "initial": False},
            "snd_wscale": {"type": "int", "initial": 0},
            "rcv_wscale": {"type": "int", "initial": 0},
            "ts_enabled": {"type": "bool", "initial": False},
            "ts_recent": {"type": "int", "initial": 0},
            "ts_clock": {"type": "int", "initial": 100},
            "srtt_ms": {"type": "int", "initial": 0},
            "rttvar_ms": {"type": "int", "initial": 0},
            "sack_ok": {"type": "bool", "initial": False},
            "has_peer_sack": {"type": "bool", "initial": False},
            "sack_high_r": {"type": "seq32", "initial": 0},
            "peer_sack_cnt": {"type": "int", "initial": 0},
            "sack1_l": {"type": "seq32", "initial": 0},
            "sack1_r": {"type": "seq32", "initial": 0},
            "sack2_l": {"type": "seq32", "initial": 0},
            "sack2_r": {"type": "seq32", "initial": 0},
            "sack3_l": {"type": "seq32", "initial": 0},
            "sack3_r": {"type": "seq32", "initial": 0},
            "sack_rtx_nxt": {"type": "seq32", "initial": 0},
            "_rtx_off": {"type": "int", "initial": 0},
            "ka_enabled": {"type": "bool", "initial": False},
            "ka_idle_ms": {"type": "int", "initial": 7200000},
            "ka_intvl_ms": {"type": "int", "initial": 75000},
            "ka_probes": {"type": "int", "initial": 9},
            "ka_sent": {"type": "int", "initial": 0},
            "nodelay": {"type": "bool", "initial": False},
            "ack_pending": {"type": "bool", "initial": False},
            "listen_backlog": {"type": "int", "initial": 4},
            "v6only": {"type": "int", "initial": 0},
            "cfg_rcv_wnd_max": {"type": "int", "initial": 8192},
            "cfg_snd_buf_max": {"type": "int", "initial": 8192},
            "cfg_delack_ms": {"type": "int", "initial": 40},
            "challenge_acks": {"type": "int", "initial": 0},
            "ca_bytes": {"type": "int", "initial": 0},
            "_ca_bump": {"type": "int", "initial": 0},
            "in_recovery": {"type": "bool", "initial": False},
            "recover_seq": {"type": "seq32", "initial": 0},
            "_rx_hit": {"type": "int", "initial": 0},
            "_tx_acked": {"type": "int", "initial": 0},
            "fin_queued": {"type": "bool", "initial": False},
            "ooo_valid": {"type": "bool", "initial": False},
            "ooo_has_fin": {"type": "bool", "initial": False},
            "ooo_seq": {"type": "seq32", "initial": 0},
            "ooo2_valid": {"type": "bool", "initial": False},
            "ooo2_has_fin": {"type": "bool", "initial": False},
            "ooo2_seq": {"type": "seq32", "initial": 0},
            "ooo3_valid": {"type": "bool", "initial": False},
            "ooo3_has_fin": {"type": "bool", "initial": False},
            "ooo3_seq": {"type": "seq32", "initial": 0},
            "ooo4_valid": {"type": "bool", "initial": False},
            "ooo4_has_fin": {"type": "bool", "initial": False},
            "ooo4_seq": {"type": "seq32", "initial": 0},
            "snd_buf": {"type": "bytes", "initial": []},
            "ooo_buf": {"type": "bytes", "initial": []},
            "ooo2_buf": {"type": "bytes", "initial": []},
            "ooo3_buf": {"type": "bytes", "initial": []},
            "ooo4_buf": {"type": "bytes", "initial": []},
        },
        "events": {
            "app.listen": {"origin": "application", "fields": {"local_ip": "bytes", "local_port": "int"}},
            "app.connect": {"origin": "application", "fields": {"local_ip": "bytes", "local_port": "int", "remote_ip": "bytes", "remote_port": "int", "iss": "seq32"}},
            "app.send": {"origin": "application", "fields": {"data": "bytes"}},
            "app.pump": {"origin": "application", "fields": {}},
            "app.recved": {"origin": "application", "fields": {"len": "int"}},
            "app.close": {"origin": "application", "fields": {}},
            "app.abort": {"origin": "application", "fields": {}},
            "app.setopt": {"origin": "application", "fields": {"opt_id": "int", "opt_val": "int"}},
            "net.listen_syn": {"origin": "network", "fields": seg_fields},
            "net.seg": {"origin": "network", "fields": seg_fields},
            "tmr.rtx": {"origin": "timer", "fields": {}},
            "tmr.delack": {"origin": "timer", "fields": {}},
            "tmr.persist": {"origin": "timer", "fields": {}},
            "tmr.tw": {"origin": "timer", "fields": {}},
            "tmr.keepalive": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "tx_ip": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes"}},
            "accepted": {"fields": {"parent_slot": "int", "remote_ip": "bytes", "remote_port": "int"}},
            "connected": {"fields": {"mss": "int"}},
            "tcp_rx_data": {"fields": {"data": "bytes"}},
            "peer_eof": {"fields": {}},
            "closed": {"fields": {"reason": "int"}},
        },
        "timers": {
            "rtx_timer": {"event": "tmr.rtx"},
            "delack_timer": {"event": "tmr.delack"},
            "persist_timer": {"event": "tmr.persist"},
            "tw_timer": {"event": "tmr.tw"},
            "keepalive_timer": {"event": "tmr.keepalive"},
        },
        "transitions": transitions,
        "invariants": [
            B.inv("TCP.IPS", B.and_(B.le_(B.b_len(B.var("local_ip")), 16), B.le_(B.b_len(B.var("remote_ip")), 16)), ["L4.TCP"]),
            B.inv("TCP.BUFS", B.and_(B.le_(B.b_len(B.var("snd_buf")), 32768),
                                     B.le_(B.b_len(B.var("ooo_buf")), 1460),
                                     B.le_(B.b_len(B.var("ooo2_buf")), 1460),
                                     B.le_(B.b_len(B.var("ooo3_buf")), 1460),
                                     B.le_(B.b_len(B.var("ooo4_buf")), 1460)), ["L4.TCP"]),
            B.inv("TCP.WND", B.and_(B.ge_(B.var("rcv_wnd"), 0), B.le_(B.var("rcv_wnd"), 32768),
                                    B.ge_(B.var("mss"), 256), B.le_(B.var("mss"), 1460),
                                    B.ge_(B.var("cfg_rcv_wnd_max"), 1460), B.le_(B.var("cfg_rcv_wnd_max"), 32768),
                                    B.ge_(B.var("cfg_snd_buf_max"), 1460), B.le_(B.var("cfg_snd_buf_max"), 32768),
                                    B.ge_(B.var("cfg_delack_ms"), 0), B.le_(B.var("cfg_delack_ms"), 500)), ["L4.TCP"]),
            B.inv("TCP.CC", B.and_(B.ge_(B.var("snd_wscale"), 0), B.le_(B.var("snd_wscale"), 9),
                                   B.ge_(B.var("rcv_wscale"), 0), B.le_(B.var("rcv_wscale"), 2),
                                   B.ge_(B.var("srtt_ms"), 0), B.le_(B.var("srtt_ms"), 12000),
                                   B.ge_(B.var("rttvar_ms"), 0), B.le_(B.var("rttvar_ms"), 12000)), ["L4.TCP"]),
            B.inv("TCP.RTO", B.and_(B.ge_(B.var("rto_ms"), 100), B.le_(B.var("rto_ms"), 60000),
                                    B.ge_(B.var("retries"), 0), B.le_(B.var("retries"), 8)), ["L4.TCP"]),
            B.inv("TCP.OPTS", B.and_(B.ge_(B.var("ka_idle_ms"), 100), B.le_(B.var("ka_idle_ms"), 86400000),
                                     B.ge_(B.var("ka_intvl_ms"), 50), B.le_(B.var("ka_intvl_ms"), 3600000),
                                     B.ge_(B.var("ka_probes"), 1), B.le_(B.var("ka_probes"), 20),
                                     B.ge_(B.var("ka_sent"), 0), B.le_(B.var("ka_sent"), 20),
                                     B.ge_(B.var("listen_backlog"), 1), B.le_(B.var("listen_backlog"), 16),
                                     B.ge_(B.var("v6only"), 0), B.le_(B.var("v6only"), 1),
                                     B.ge_(B.var("peer_sack_cnt"), 0), B.le_(B.var("peer_sack_cnt"), 3),
                                     B.ge_(B.var("_rtx_off"), 0), B.le_(B.var("_rtx_off"), 32768),
                                     B.ge_(B.var("challenge_acks"), 0), B.le_(B.var("challenge_acks"), 1000000000)), ["L4.TCP"]),
        ],
    }


def build_igmpv2_host(B):
    reqs = {"L3.IGMP2": {"source": "spec/stack/l3-igmpv2.md", "interpretation": "RFC 2236 IGMPv2 host membership"}}
    zero4 = B.bytes_lit([0, 0, 0, 0])
    all_routers = B.bytes_lit([224, 0, 0, 2])
    delay_ms = B.mul_(B.min_(50, B.max_(B.ev("max_resp_ds"), 1)), 50)
    match_query = B.and_(
        B.eq_(B.ev("msg_type"), 17),
        B.or_(B.eq_(B.ev("group_ip"), zero4), B.eq_(B.ev("group_ip"), B.var("group_ip"))),
    )
    match_report = B.and_(B.eq_(B.ev("msg_type"), 22), B.eq_(B.ev("group_ip"), B.var("group_ip")))
    leave_reset = [
        B.act_set("group_ip", zero4),
        B.act_set("last_reporter", False),
    ]
    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "igmpv2-host",
        "scope": {"terminal_states": [], "excluded": ["IGMPv3 source-specific multicast"]},
        "states": ["NON_MEMBER", "DELAYING_MEMBER", "IDLE_MEMBER"],
        "initial_state": "NON_MEMBER",
        "requirements": reqs,
        "variables": {
            "slot_id": {"type": "int", "initial": 0},
            "group_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "local_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "last_reporter": {"type": "bool", "initial": False},
        },
        "events": {
            "app.join": {"origin": "application", "fields": {"slot_id": "int", "local_ip": "bytes", "group_ip": "bytes"}},
            "app.leave": {"origin": "application", "fields": {}},
            "igmp.rx": {"origin": "network", "fields": {"msg_type": "int", "max_resp_ds": "int", "group_ip": "bytes"}},
            "tmr.report": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "tx_ip": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes"}},
            "mcast_sync": {"fields": {"slot": "int", "active": "int", "group_ip": "bytes"}},
        },
        "timers": {"report_timer": {"event": "tmr.report"}},
        "transitions": [
            B.rule("IGMP.JOIN_NEW", "NON_MEMBER", "DELAYING_MEMBER", "app.join",
                   B.and_(B.ge_(B.ev("slot_id"), 0), B.le_(B.ev("slot_id"), 3),
                          B.eq_(B.b_len(B.ev("local_ip")), 4), B.eq_(B.b_len(B.ev("group_ip")), 4),
                          B.ge_(B.u8(B.ev("group_ip"), 0), 224), B.le_(B.u8(B.ev("group_ip"), 0), 239)),
                   [B.act_set("slot_id", B.ev("slot_id")),
                    B.act_set("local_ip", B.b_slice(B.ev("local_ip"), 0, 4)),
                    B.act_set("group_ip", B.b_slice(B.ev("group_ip"), 0, 4)),
                    B.act_set("last_reporter", True),
                    B.act_emit("mcast_sync", slot=B.var("slot_id"), active=1, group_ip=B.var("group_ip")),
                    B.act_emit("tx_ip", src_ip=B.var("local_ip"), dst_ip=B.var("group_ip"), proto=2,
                               payload=_igmp_build_pkt(B, 22, 0, B.var("group_ip"))),
                    B.act_arm("report_timer", 200)],
                   ["L3.IGMP2"]),
            B.rule("IGMP.LEAVE_DEL_SEND", "DELAYING_MEMBER", "NON_MEMBER", "app.leave",
                   B.var("last_reporter"),
                   [B.act_cancel("report_timer"),
                    B.act_emit("mcast_sync", slot=B.var("slot_id"), active=0, group_ip=zero4),
                    B.act_emit("tx_ip", src_ip=B.var("local_ip"), dst_ip=all_routers, proto=2,
                               payload=_igmp_build_pkt(B, 23, 0, B.var("group_ip"))),
                    *leave_reset],
                   ["L3.IGMP2"]),
            B.rule("IGMP.LEAVE_DEL_QUIET", "DELAYING_MEMBER", "NON_MEMBER", "app.leave",
                   B.not_(B.var("last_reporter")),
                   [B.act_cancel("report_timer"),
                    B.act_emit("mcast_sync", slot=B.var("slot_id"), active=0, group_ip=zero4),
                    *leave_reset],
                   ["L3.IGMP2"]),
            B.rule("IGMP.LEAVE_IDLE_SEND", "IDLE_MEMBER", "NON_MEMBER", "app.leave",
                   B.var("last_reporter"),
                   [B.act_emit("mcast_sync", slot=B.var("slot_id"), active=0, group_ip=zero4),
                    B.act_emit("tx_ip", src_ip=B.var("local_ip"), dst_ip=all_routers, proto=2,
                               payload=_igmp_build_pkt(B, 23, 0, B.var("group_ip"))),
                    *leave_reset],
                   ["L3.IGMP2"]),
            B.rule("IGMP.LEAVE_IDLE_QUIET", "IDLE_MEMBER", "NON_MEMBER", "app.leave",
                   B.not_(B.var("last_reporter")),
                   [B.act_emit("mcast_sync", slot=B.var("slot_id"), active=0, group_ip=zero4),
                    *leave_reset],
                   ["L3.IGMP2"]),
            B.rule("IGMP.LEAVE_NON", "NON_MEMBER", "NON_MEMBER", "app.leave", True, [], ["L3.IGMP2"]),
            B.rule("IGMP.RX_NON", "NON_MEMBER", "NON_MEMBER", "igmp.rx", True, [], ["L3.IGMP2"]),
            B.rule("IGMP.RX_QUERY_IDLE", "IDLE_MEMBER", "DELAYING_MEMBER", "igmp.rx",
                   match_query, [B.act_arm("report_timer", delay_ms)], ["L3.IGMP2"]),
            B.rule("IGMP.RX_OTHER_IDLE", "IDLE_MEMBER", "IDLE_MEMBER", "igmp.rx",
                   B.not_(match_query), [], ["L3.IGMP2"]),
            B.rule("IGMP.RX_REPORT_SUPPRESS", "DELAYING_MEMBER", "IDLE_MEMBER", "igmp.rx",
                   match_report, [B.act_cancel("report_timer"), B.act_set("last_reporter", False)], ["L3.IGMP2"]),
            B.rule("IGMP.RX_OTHER_DELAY", "DELAYING_MEMBER", "DELAYING_MEMBER", "igmp.rx",
                   B.not_(match_report), [], ["L3.IGMP2"]),
            B.rule("IGMP.TMR_REPORT", "DELAYING_MEMBER", "IDLE_MEMBER", "tmr.report", True,
                   [B.act_set("last_reporter", True),
                    B.act_emit("tx_ip", src_ip=B.var("local_ip"), dst_ip=B.var("group_ip"), proto=2,
                               payload=_igmp_build_pkt(B, 22, 0, B.var("group_ip")))],
                   ["L3.IGMP2"]),
            B.rule("IGMP.TMR_NOOP_IDLE", "IDLE_MEMBER", "IDLE_MEMBER", "tmr.report", True, [], ["L3.IGMP2"]),
            B.rule("IGMP.TMR_NOOP_NON", "NON_MEMBER", "NON_MEMBER", "tmr.report", True, [], ["L3.IGMP2"]),
        ],
        "invariants": [
            B.inv("IGMP.LEN", B.and_(
                B.eq_(B.b_len(B.var("group_ip")), 4),
                B.eq_(B.b_len(B.var("local_ip")), 4),
                B.ge_(B.var("slot_id"), 0), B.le_(B.var("slot_id"), 3),
            ), ["L3.IGMP2"]),
        ],
    }


def build_dhcpv4_client(B):
    reqs = {"CTRL.DHCP": {"source": "spec/stack/ctrl-dhcp-dns.md", "interpretation": "RFC 2131 DHCPv4 full lifecycle (DORA, T1/T2/Expiry, NAK, Release, Decline)"}}
    bcast = B.bytes_lit([255, 255, 255, 255])
    zero4 = B.bytes_lit([0, 0, 0, 0])
    def_mask = B.bytes_lit([255, 255, 255, 0])
    magic = B.bytes_lit([99, 130, 83, 99])

    def build_dhcp_pkt(msg_type, ciaddr, dst_ip, bcast_flag, mac, xid_e, req_ip, srv_ip, include_prl=True):
        parts = [B.bytes_lit([53, 1, msg_type])]
        if req_ip is not None:
            parts.extend([B.bytes_lit([50, 4]), req_ip])
        if srv_ip is not None:
            parts.extend([B.bytes_lit([54, 4]), srv_ip])
        if include_prl:
            parts.append(B.bytes_lit([55, 5, 1, 3, 6, 51, 54]))
        parts.append(B.bytes_lit([255]))
        opts = B.b_concat(*parts)
        flags_b = B.bytes_lit([0, 0, 0x80, 0]) if bcast_flag else B.bytes_lit([0, 0, 0, 0])
        bootp = B.b_concat(
            B.bytes_lit([1, 1, 6, 0]),
            B.pack32be(xid_e),
            flags_b,
            ciaddr,
            zero4, zero4, zero4,
            mac,
            B.bytes_lit([0] * 202),  # 10B chaddr pad + 64B sname + 128B file
            magic,
            opts,
        )
        return _udp_build_pkt(B, ciaddr, dst_ip, 68, 67, bootp)

    # Parse DHCP options (1, 3, 6, 51, 53, 54) sequentially across up to 12 TLV hops in dhcp.rx,
    # then emit dhcp.rx_parsed so real routers putting Opt 54/51/125/etc. before Opt 53 bind cleanly.
    p = B.ev("payload")
    yiaddr = B.b_slice(p, 16, 4)

    def scan_tlv_acts():
        acts = [
            B.act_set("_opt_off", 240),
            B.act_set("_mtype", 0),
            B.act_set("_t_lease", 60),
            B.act_set("_t_mask", B.var("netmask")),
            B.act_set("_t_gw", B.var("gateway")),
            B.act_set("_t_dns", B.var("dns_ip")),
            B.act_set("_t_srv", zero4),
        ]
        op_v = B.u8(p, B.var("_opt_off"))
        ol_v = B.u8(p, B.add_(B.var("_opt_off"), 1))
        vp_v = B.add_(B.var("_opt_off"), 2)
        in_range1 = B.and_(B.ge_(ol_v, 1), B.ge_(vp_v, 0), B.le_(B.add_(vp_v, 1), B.b_len(p)))
        in_range4 = B.and_(B.ge_(ol_v, 4), B.ge_(vp_v, 0), B.le_(B.add_(vp_v, 4), B.b_len(p)))
        step_v = B.ite_(B.eq_(op_v, 0), 1, B.ite_(B.eq_(op_v, 255), 0, B.add_(2, ol_v)))
        raw_lt = B.u32be_int(p, vp_v)
        clamped_lt = B.ite_(B.ge_(raw_lt, 10), B.min_(86400, raw_lt), 10)
        for _ in range(12):
            acts.append(B.act_set("_mtype", B.ite_(B.and_(B.eq_(op_v, 53), in_range1, B.eq_(B.var("_mtype"), 0)),
                                                   B.u8(p, vp_v), B.var("_mtype"))))
            acts.append(B.act_set("_t_mask", B.ite_(B.and_(B.eq_(op_v, 1), in_range4),
                                                    B.b_slice(p, vp_v, 4), B.var("_t_mask"))))
            acts.append(B.act_set("_t_gw", B.ite_(B.and_(B.eq_(op_v, 3), in_range4),
                                                  B.b_slice(p, vp_v, 4), B.var("_t_gw"))))
            acts.append(B.act_set("_t_dns", B.ite_(B.and_(B.eq_(op_v, 6), in_range4),
                                                   B.b_slice(p, vp_v, 4), B.var("_t_dns"))))
            acts.append(B.act_set("_t_lease", B.ite_(B.and_(B.eq_(op_v, 51), in_range4),
                                                     clamped_lt, B.var("_t_lease"))))
            acts.append(B.act_set("_t_srv", B.ite_(B.and_(B.eq_(op_v, 54), in_range4),
                                                   B.b_slice(p, vp_v, 4), B.var("_t_srv"))))
            acts.append(B.act_set("_opt_off", B.add_(B.var("_opt_off"), step_v)))
        acts.append(B.act_set("_t_srv", B.ite_(B.eq_(B.var("_t_srv"), zero4),
                                               B.b_slice(B.ev("src_ip"), 0, 4), B.var("_t_srv"))))
        acts.append(B.act_emit(
            "rx_parsed",
            mtype=B.var("_mtype"),
            yiaddr=yiaddr,
            netmask=B.var("_t_mask"),
            gateway=B.var("_t_gw"),
            dns_ip=B.var("_t_dns"),
            lease_s=B.var("_t_lease"),
            server_ip=B.var("_t_srv"),
        ))
        return acts

    valid_reply = B.and_(
        B.ge_(B.b_len(p), 244),
        B.eq_(B.u8(p, 0), 2),
        B.eq_(B.u32be_int(p, 4), B.var("xid")),
        B.eq_(B.b_slice(p, 236, 4), magic),
        B.eq_(B.b_len(B.ev("src_ip")), 4),
    )
    valid_parsed = B.and_(
        B.eq_(B.b_len(B.ev("yiaddr")), 4),
        B.eq_(B.b_len(B.ev("netmask")), 4),
        B.eq_(B.b_len(B.ev("gateway")), 4),
        B.eq_(B.b_len(B.ev("dns_ip")), 4),
        B.eq_(B.b_len(B.ev("server_ip")), 4),
        B.ge_(B.ev("lease_s"), 10),
        B.le_(B.ev("lease_s"), 86400),
    )
    g_offer = B.and_(valid_parsed, B.eq_(B.ev("mtype"), 2))
    g_ack = B.and_(valid_parsed, B.eq_(B.ev("mtype"), 5))
    g_nak = B.and_(valid_parsed, B.ne_(B.ev("mtype"), 5), B.eq_(B.ev("mtype"), 6))
    apply_parsed_offer = [
        B.act_set("offered_ip", B.ev("yiaddr")),
        B.act_set("server_ip", B.ev("server_ip")),
        B.act_set("netmask", B.ev("netmask")),
        B.act_set("gateway", B.ev("gateway")),
        B.act_set("dns_ip", B.ev("dns_ip")),
        B.act_set("lease_s", B.ev("lease_s")),
    ]
    apply_parsed_ack = [
        B.act_set("offered_ip", B.ev("yiaddr")),
        B.act_set("netmask", B.ev("netmask")),
        B.act_set("gateway", B.ev("gateway")),
        B.act_set("dns_ip", B.ev("dns_ip")),
        B.act_set("lease_s", B.ev("lease_s")),
    ]

    disc_pkt = build_dhcp_pkt(1, zero4, bcast, True, B.b_slice(B.ev("mac"), 0, 6), B.ev("xid"), None, None)
    req_pkt = build_dhcp_pkt(3, zero4, bcast, True, B.var("client_mac"), B.var("xid"), B.var("offered_ip"), B.var("server_ip"))
    retry_disc = build_dhcp_pkt(1, zero4, bcast, True, B.var("client_mac"), B.var("xid"), None, None)
    retry_req = build_dhcp_pkt(3, zero4, bcast, True, B.var("client_mac"), B.var("xid"), B.var("offered_ip"), B.var("server_ip"))
    renew_req = build_dhcp_pkt(3, B.var("offered_ip"), B.var("server_ip"), False, B.var("client_mac"), B.var("xid"), None, None)
    rebind_req = build_dhcp_pkt(3, B.var("offered_ip"), bcast, True, B.var("client_mac"), B.var("xid"), None, None)
    rel_pkt = build_dhcp_pkt(7, B.var("offered_ip"), B.var("server_ip"), False, B.var("client_mac"), B.var("xid"), None, B.var("server_ip"), include_prl=False)
    dec_pkt = build_dhcp_pkt(4, zero4, bcast, True, B.var("client_mac"), B.var("xid"), B.var("offered_ip"), B.var("server_ip"), include_prl=False)

    t1_ms = B.mul_(B.var("lease_s"), 500)
    t2_delta_ms = B.mul_(B.var("lease_s"), 375)
    exp_delta_ms = B.mul_(B.var("lease_s"), 125)
    cancel_all = [B.act_cancel("retry_timer"), B.act_cancel("t1_timer"), B.act_cancel("t2_timer"), B.act_cancel("lease_timer")]
    clear_and_expire = [
        B.act_set("offered_ip", zero4),
        B.act_set("retries", 0),
        B.act_emit("lease_expired", ip=zero4, mask=def_mask, gw=zero4, dns_ip=zero4),
    ]
    emit_bound = B.act_emit("lease_assigned", ip=B.var("offered_ip"), mask=B.var("netmask"),
                            gw=B.var("gateway"), dns_ip=B.var("dns_ip"))

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "dhcpv4-client",
        "scope": {"terminal_states": [], "excluded": ["DHCP relay", "options > 12"]},
        "states": ["INIT", "SELECTING", "REQUESTING", "BOUND", "RENEWING", "REBINDING"],
        "initial_state": "INIT",
        "requirements": reqs,
        "variables": {
            "xid": {"type": "int", "initial": 0x10203040},
            "retries": {"type": "int", "initial": 0},
            "lease_s": {"type": "int", "initial": 60},
            "_opt_off": {"type": "int", "initial": 240},
            "_mtype": {"type": "int", "initial": 0},
            "_t_lease": {"type": "int", "initial": 60},
            "client_mac": {"type": "bytes", "initial": [2, 0, 0, 0, 0, 1]},
            "offered_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "server_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "netmask": {"type": "bytes", "initial": [255, 255, 255, 0]},
            "gateway": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "dns_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "_t_mask": {"type": "bytes", "initial": [255, 255, 255, 0]},
            "_t_gw": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "_t_dns": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "_t_srv": {"type": "bytes", "initial": [0, 0, 0, 0]},
        },
        "events": {
            "dhcp.start": {"origin": "application", "fields": {"mac": "bytes", "xid": "int"}},
            "dhcp.release": {"origin": "application", "fields": {}},
            "dhcp.decline": {"origin": "application", "fields": {}},
            "dhcp.rx": {"origin": "network", "fields": {"src_ip": "bytes", "payload": "bytes"}},
            "dhcp.rx_parsed": {"origin": "network", "fields": {
                "mtype": "int", "yiaddr": "bytes", "netmask": "bytes",
                "gateway": "bytes", "dns_ip": "bytes", "lease_s": "int", "server_ip": "bytes",
            }},
            "dhcp.tmr": {"origin": "timer", "fields": {}},
            "dhcp.t1_tmr": {"origin": "timer", "fields": {}},
            "dhcp.t2_tmr": {"origin": "timer", "fields": {}},
            "dhcp.lease_tmr": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "tx_ip": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes"}},
            "rx_parsed": {"fields": {
                "mtype": "int", "yiaddr": "bytes", "netmask": "bytes",
                "gateway": "bytes", "dns_ip": "bytes", "lease_s": "int", "server_ip": "bytes",
            }},
            "lease_assigned": {"fields": {"ip": "bytes", "mask": "bytes", "gw": "bytes", "dns_ip": "bytes"}},
            "lease_expired": {"fields": {"ip": "bytes", "mask": "bytes", "gw": "bytes", "dns_ip": "bytes"}},
        },
        "timers": {
            "retry_timer": {"event": "dhcp.tmr"},
            "t1_timer": {"event": "dhcp.t1_tmr"},
            "t2_timer": {"event": "dhcp.t2_tmr"},
            "lease_timer": {"event": "dhcp.lease_tmr"},
        },
        "transitions": [
            B.rule("DHCP.START", "INIT", "SELECTING", "dhcp.start",
                   B.and_(B.eq_(B.b_len(B.ev("mac")), 6), B.ge_(B.ev("xid"), 1)),
                   [*cancel_all,
                    B.act_set("client_mac", B.b_slice(B.ev("mac"), 0, 6)),
                    B.act_set("xid", B.ev("xid")),
                    B.act_set("retries", 0),
                    B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip", src_ip=zero4, dst_ip=bcast, proto=17, payload=disc_pkt)],
                   ["CTRL.DHCP"]),
            *[B.rule(f"DHCP.RX_SCAN_{st}", st, st, "dhcp.rx", valid_reply, scan_tlv_acts(), ["CTRL.DHCP"])
              for st in ("SELECTING", "REQUESTING", "RENEWING", "REBINDING")],
            *[B.rule(f"DHCP.RX_IGNORE_{st}", st, st, "dhcp.rx", B.not_(valid_reply), [], ["CTRL.DHCP"])
              for st in ("SELECTING", "REQUESTING", "RENEWING", "REBINDING")],
            *[B.rule(f"DHCP.RX_NOOP_{st}", st, st, "dhcp.rx", True, [], ["CTRL.DHCP"])
              for st in ("INIT", "BOUND")],
            B.rule("DHCP.OFFER", "SELECTING", "REQUESTING", "dhcp.rx_parsed",
                   g_offer,
                   [*apply_parsed_offer,
                    B.act_set("retries", 0),
                    B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip", src_ip=zero4, dst_ip=bcast, proto=17, payload=req_pkt)],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.PARSED_IGNORE_SEL", "SELECTING", "SELECTING", "dhcp.rx_parsed",
                   B.not_(g_offer), [], ["CTRL.DHCP"]),
            B.rule("DHCP.ACK", "REQUESTING", "BOUND", "dhcp.rx_parsed",
                   g_ack,
                   [B.act_cancel("retry_timer"),
                    *apply_parsed_ack,
                    B.act_arm("t1_timer", t1_ms),
                    emit_bound],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.NAK_REQ", "REQUESTING", "INIT", "dhcp.rx_parsed",
                   g_nak,
                   [*cancel_all, B.act_set("offered_ip", zero4), B.act_set("retries", 0)],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.PARSED_IGNORE_REQ", "REQUESTING", "REQUESTING", "dhcp.rx_parsed",
                   B.and_(B.not_(g_ack), B.not_(g_nak)), [], ["CTRL.DHCP"]),

            # BOUND -> RENEWING -> REBINDING -> INIT
            B.rule("DHCP.T1_RENEW", "BOUND", "RENEWING", "dhcp.t1_tmr", True,
                   [B.act_set("retries", 0),
                    B.act_arm("retry_timer", 1000),
                    B.act_arm("t2_timer", t2_delta_ms),
                    B.act_emit("tx_ip", src_ip=B.var("offered_ip"), dst_ip=B.var("server_ip"), proto=17, payload=renew_req)],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.RENEW_ACK", "RENEWING", "BOUND", "dhcp.rx_parsed",
                   g_ack,
                   [B.act_cancel("retry_timer"),
                    B.act_cancel("t2_timer"),
                    *apply_parsed_ack,
                    B.act_arm("t1_timer", t1_ms),
                    emit_bound],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.RENEW_NAK", "RENEWING", "INIT", "dhcp.rx_parsed",
                   g_nak,
                   [*cancel_all, *clear_and_expire],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.PARSED_IGNORE_RENEW", "RENEWING", "RENEWING", "dhcp.rx_parsed",
                   B.and_(B.not_(g_ack), B.not_(g_nak)), [], ["CTRL.DHCP"]),
            B.rule("DHCP.T2_REBIND", "RENEWING", "REBINDING", "dhcp.t2_tmr", True,
                   [B.act_cancel("retry_timer"),
                    B.act_set("retries", 0),
                    B.act_arm("retry_timer", 1000),
                    B.act_arm("lease_timer", exp_delta_ms),
                    B.act_emit("tx_ip", src_ip=B.var("offered_ip"), dst_ip=bcast, proto=17, payload=rebind_req)],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.REBIND_ACK", "REBINDING", "BOUND", "dhcp.rx_parsed",
                   g_ack,
                   [B.act_cancel("retry_timer"),
                    B.act_cancel("lease_timer"),
                    *apply_parsed_offer,
                    B.act_arm("t1_timer", t1_ms),
                    emit_bound],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.REBIND_NAK", "REBINDING", "INIT", "dhcp.rx_parsed",
                   g_nak,
                   [*cancel_all, *clear_and_expire],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.PARSED_IGNORE_REBIND", "REBINDING", "REBINDING", "dhcp.rx_parsed",
                   B.and_(B.not_(g_ack), B.not_(g_nak)), [], ["CTRL.DHCP"]),
            *[B.rule(f"DHCP.PARSED_NOOP_{st}", st, st, "dhcp.rx_parsed", True, [], ["CTRL.DHCP"])
              for st in ("INIT", "BOUND")],
            B.rule("DHCP.LEASE_EXP", "REBINDING", "INIT", "dhcp.lease_tmr", True,
                   [B.act_cancel("retry_timer"), *clear_and_expire],
                   ["CTRL.DHCP"]),

            # Release & Decline
            *[B.rule(f"DHCP.RELEASE_{st}", st, "INIT", "dhcp.release", True,
                     [*cancel_all,
                      B.act_emit("tx_ip", src_ip=B.var("offered_ip"), dst_ip=B.var("server_ip"), proto=17, payload=rel_pkt),
                      *clear_and_expire],
                     ["CTRL.DHCP"])
              for st in ("BOUND", "RENEWING", "REBINDING")],
            *[B.rule(f"DHCP.RELEASE_NOOP_{st}", st, st, "dhcp.release", True, [], ["CTRL.DHCP"])
              for st in ("INIT", "SELECTING", "REQUESTING")],
            *[B.rule(f"DHCP.DECLINE_{st}", st, "INIT", "dhcp.decline", True,
                     [*cancel_all,
                      B.act_emit("lease_expired", ip=zero4, mask=def_mask, gw=zero4, dns_ip=zero4),
                      B.act_emit("tx_ip", src_ip=zero4, dst_ip=bcast, proto=17, payload=dec_pkt),
                      B.act_set("offered_ip", zero4),
                      B.act_set("retries", 0)],
                     ["CTRL.DHCP"])
              for st in ("REQUESTING", "BOUND")],
            *[B.rule(f"DHCP.DECLINE_NOOP_{st}", st, st, "dhcp.decline", True, [], ["CTRL.DHCP"])
              for st in ("INIT", "SELECTING", "RENEWING", "REBINDING")],

            # Retry timers & timer NOOPs across all states
            B.rule("DHCP.RETRY_SEL", "SELECTING", "SELECTING", "dhcp.tmr", B.lt_(B.var("retries"), 4),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)), B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip", src_ip=zero4, dst_ip=bcast, proto=17, payload=retry_disc)], ["CTRL.DHCP"]),
            B.rule("DHCP.RETRY_SEL_FAIL", "SELECTING", "INIT", "dhcp.tmr", B.ge_(B.var("retries"), 4), [], ["CTRL.DHCP"]),
            B.rule("DHCP.RETRY_REQ", "REQUESTING", "REQUESTING", "dhcp.tmr", B.lt_(B.var("retries"), 4),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)), B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip", src_ip=zero4, dst_ip=bcast, proto=17, payload=retry_req)], ["CTRL.DHCP"]),
            B.rule("DHCP.RETRY_REQ_FAIL", "REQUESTING", "SELECTING", "dhcp.tmr", B.ge_(B.var("retries"), 4), [], ["CTRL.DHCP"]),
            B.rule("DHCP.RETRY_RENEW", "RENEWING", "RENEWING", "dhcp.tmr", B.lt_(B.var("retries"), 4),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)), B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip", src_ip=B.var("offered_ip"), dst_ip=B.var("server_ip"), proto=17, payload=renew_req)],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.RETRY_RENEW_DONE", "RENEWING", "RENEWING", "dhcp.tmr", B.ge_(B.var("retries"), 4), [], ["CTRL.DHCP"]),
            B.rule("DHCP.RETRY_REBIND", "REBINDING", "REBINDING", "dhcp.tmr", B.lt_(B.var("retries"), 4),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)), B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip", src_ip=B.var("offered_ip"), dst_ip=bcast, proto=17, payload=rebind_req)],
                   ["CTRL.DHCP"]),
            B.rule("DHCP.RETRY_REBIND_DONE", "REBINDING", "REBINDING", "dhcp.tmr", B.ge_(B.var("retries"), 4), [], ["CTRL.DHCP"]),
            *[B.rule(f"DHCP.TMR_NOOP_{st}", st, st, "dhcp.tmr", True, [], ["CTRL.DHCP"])
              for st in ("INIT", "BOUND")],
            *[B.rule(f"DHCP.T1_NOOP_{st}", st, st, "dhcp.t1_tmr", True, [], ["CTRL.DHCP"])
              for st in ("INIT", "SELECTING", "REQUESTING", "RENEWING", "REBINDING")],
            *[B.rule(f"DHCP.T2_NOOP_{st}", st, st, "dhcp.t2_tmr", True, [], ["CTRL.DHCP"])
              for st in ("INIT", "SELECTING", "REQUESTING", "BOUND", "REBINDING")],
            *[B.rule(f"DHCP.LEASE_NOOP_{st}", st, st, "dhcp.lease_tmr", True, [], ["CTRL.DHCP"])
              for st in ("INIT", "SELECTING", "REQUESTING", "BOUND", "RENEWING")],
        ],
        "invariants": [
            B.inv("DHCP.MAC", B.eq_(B.b_len(B.var("client_mac")), 6), ["CTRL.DHCP"]),
            B.inv("DHCP.IPS", B.and_(B.eq_(B.b_len(B.var("offered_ip")), 4), B.eq_(B.b_len(B.var("server_ip")), 4),
                                     B.eq_(B.b_len(B.var("netmask")), 4), B.eq_(B.b_len(B.var("gateway")), 4),
                                     B.eq_(B.b_len(B.var("dns_ip")), 4)), ["CTRL.DHCP"]),
            B.inv("DHCP.RETRIES", B.and_(B.ge_(B.var("retries"), 0), B.le_(B.var("retries"), 4)), ["CTRL.DHCP"]),
            B.inv("DHCP.LEASE", B.and_(B.ge_(B.var("lease_s"), 10), B.le_(B.var("lease_s"), 86400)), ["CTRL.DHCP"]),
        ],
    }


def build_dns_resolver(B):
    reqs = {"CTRL.DNS": {"source": "spec/stack/ctrl-dhcp-dns.md", "interpretation": "RFC 1035/2308/2782/3596 dual-stack DNS A/AAAA/PTR/TXT/SRV resolver + TC=1 TCP fallback"}}
    msg = B.ev("payload")

    ans_off = B.add_(16, B.b_len(B.var("qname_wire")))  # 12 + len(qname_wire) + QTYPE(2) + QCLASS(2)
    flags_hi = B.u8(msg, 2)
    flags_lo = B.u8(msg, 3)
    qr = B.ge_(flags_hi, 128)
    tc_flag = _u8_has_bit(B, flags_hi, 2)
    rcode = _u8_low_nibble(B, flags_lo)
    ancount = B.u16be(msg, 6)
    rx_hdr_ok = B.and_(B.ge_(B.b_len(msg), 12), qr, B.eq_(B.u16be(msg, 0), B.var("txid")))

    # Bounded 6-RR answer scan (supports CNAME chains + A/AAAA/PTR/TXT/SRV RRs)
    mlen = B.b_len(msg)
    lo = B.var("_lbl_off")
    lb = B.var("_lbl_b")
    l_go = B.and_(B.eq_(B.var("_lbl_done"), 0), B.lt_(lo, mlen))
    scan_dns_acts = [
        B.act_set("_rr_off", ans_off),
        B.act_set("_rr_rem", ancount),
        B.act_set("_rr_found", 0),
        B.act_set("_rr_ttl", 60),
        B.act_set("_rr_rdata_off", 0),
        B.act_set("_rr_ip", B.bytes_lit([0, 0, 0, 0])),
    ]
    qt = B.var("qtype")
    dl_v = B.var("_rr_dl")
    rdlen_ok = B.or_(
        B.and_(B.eq_(qt, 1), B.eq_(dl_v, 4)),
        B.and_(B.eq_(qt, 28), B.eq_(dl_v, 16)),
        B.and_(B.or_(B.eq_(qt, 12), B.eq_(qt, 16)), B.ge_(dl_v, 1), B.le_(dl_v, 255)),
        B.and_(B.eq_(qt, 33), B.ge_(dl_v, 7), B.le_(dl_v, 255)),
    )
    for _ in range(6):
        rr_act = B.and_(B.gt_(B.var("_rr_rem"), 0), B.lt_(B.var("_rr_off"), mlen))
        scan_dns_acts.extend([
            B.act_set("_lbl_off", B.var("_rr_off")),
            B.act_set("_lbl_done", B.ite_(rr_act, 0, 1)),
        ])
        for _ in range(5):
            scan_dns_acts.extend([
                B.act_set("_lbl_b", B.ite_(l_go, B.u8(msg, lo), -1)),
                B.act_set("_lbl_off", B.ite_(B.ge_(lb, 192), B.min_(mlen, B.add_(lo, 2)),
                                             B.ite_(B.eq_(lb, 0), B.min_(mlen, B.add_(lo, 1)),
                                             B.ite_(B.and_(B.gt_(lb, 0), B.lt_(lb, 64)), B.min_(mlen, B.add_(lo, 1, lb)), lo)))),
                B.act_set("_lbl_done", B.ite_(B.or_(B.lt_(lb, 0), B.ge_(lb, 192), B.eq_(lb, 0), B.ge_(lb, 64)), 1, 0)),
            ])
        rr_hdr_ok = B.and_(B.gt_(B.var("_rr_rem"), 0), B.le_(B.add_(lo, 10), mlen))
        scan_dns_acts.extend([
            B.act_set("_rr_t", B.ite_(rr_hdr_ok, B.u16be(msg, lo), 0)),
            B.act_set("_rr_c", B.ite_(rr_hdr_ok, B.u16be(msg, B.add_(lo, 2)), 0)),
            B.act_set("_rr_dl", B.ite_(rr_hdr_ok, B.u16be(msg, B.add_(lo, 8)), 0)),
        ])
        rr_hit = B.and_(
            rr_hdr_ok,
            B.eq_(B.var("_rr_found"), 0),
            B.eq_(B.var("_rr_t"), qt),
            B.eq_(B.var("_rr_c"), 1),
            rdlen_ok,
            B.le_(B.add_(lo, 10, dl_v), mlen),
        )
        scan_dns_acts.extend([
            B.act_set("_rr_ip", B.ite_(rr_hit, B.b_slice(B.b_slice(msg, B.add_(lo, 10), dl_v), 0, 255), B.var("_rr_ip"))),
            B.act_set("_rr_rdata_off", B.ite_(rr_hit, B.add_(lo, 10), B.var("_rr_rdata_off"))),
            B.act_set("_rr_ttl", B.ite_(rr_hit, B.u32be_int(msg, B.add_(lo, 4)), B.var("_rr_ttl"))),
            B.act_set("_rr_found", B.ite_(rr_hit, 1, B.var("_rr_found"))),
            B.act_set("_rr_off", B.ite_(rr_hdr_ok, B.min_(mlen, B.add_(lo, 10, dl_v)), mlen)),
            B.act_set("_rr_rem", B.ite_(rr_hdr_ok, B.sub_(B.var("_rr_rem"), 1), 0)),
        ])

    query_pkt = B.b_concat(
        B.pack16be(B.var("txid")),
        B.bytes_lit([0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        B.var("qname_wire"),
        B.pack16be(B.var("qtype")),
        B.bytes_lit([0x00, 0x01]),
    )
    start_query_pkt = B.b_concat(
        B.pack16be(B.ev("txid")),
        B.bytes_lit([0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        B.b_slice(B.ev("qname_wire"), 0, 255),
        B.pack16be(B.ev("qtype")),
        B.bytes_lit([0x00, 0x01]),
    )
    udp_q_start = _udp_build_pkt(B, B.b_slice(B.ev("src_ip"), 0, 16), B.b_slice(B.ev("server_ip"), 0, 16),
                                 53001, 53, start_query_pkt)
    udp_q_retry = _udp_build_pkt(B, B.var("src_ip"), B.var("server_ip"), 53001, 53, query_pkt)
    ip_len_ok = lambda x: B.or_(B.eq_(B.b_len(x), 4), B.eq_(B.b_len(x), 16))
    ev_qt = B.ev("qtype")
    qtype_ok = B.or_(B.eq_(ev_qt, 1), B.eq_(ev_qt, 12), B.eq_(ev_qt, 16), B.eq_(ev_qt, 28), B.eq_(ev_qt, 33))
    valid_resolve_ev = B.and_(
        ip_len_ok(B.ev("src_ip")), B.eq_(B.b_len(B.ev("src_ip")), B.b_len(B.ev("server_ip"))),
        B.ge_(B.b_len(B.ev("qname_wire")), 2), B.le_(B.b_len(B.ev("qname_wire")), 255),
        B.ge_(B.ev("txid"), 1), B.le_(B.ev("txid"), 65535),
        B.ge_(ev_qt, 1), B.le_(ev_qt, 33), qtype_ok,
    )
    cache_hit_cond = B.and_(valid_resolve_ev, B.eq_(B.ev("qname_wire"), B.var("qname_wire")), B.eq_(ev_qt, B.var("qtype")))
    ttl_ms_e = B.mul_(B.min_(60, B.max_(1, B.var("_rr_ttl"))), 1000)

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "dns-resolver",
        "scope": {"terminal_states": [], "excluded": ["Multi-question queries", "RRs > 6", "Compressed DNS response messages > 1500 bytes"]},
        "states": ["IDLE", "QUERYING", "CACHED"],
        "initial_state": "IDLE",
        "requirements": reqs,
        "variables": {
            "txid": {"type": "int", "initial": 0},
            "qtype": {"type": "int", "initial": 1},
            "retries": {"type": "int", "initial": 0},
            "src_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "server_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "qname_wire": {"type": "bytes", "initial": []},
            "resolved_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "ttl_s": {"type": "int", "initial": 60},
            "_rr_off": {"type": "int", "initial": 0},
            "_rr_rem": {"type": "int", "initial": 0},
            "_rr_found": {"type": "int", "initial": 0},
            "_rr_ttl": {"type": "int", "initial": 60},
            "_rr_t": {"type": "int", "initial": 0},
            "_rr_c": {"type": "int", "initial": 0},
            "_rr_dl": {"type": "int", "initial": 0},
            "_rr_rdata_off": {"type": "int", "initial": 0},
            "_lbl_off": {"type": "int", "initial": 0},
            "_lbl_done": {"type": "int", "initial": 0},
            "_lbl_b": {"type": "int", "initial": -1},
            "_rr_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
        },
        "events": {
            "dns.resolve": {"origin": "application", "fields": {"src_ip": "bytes", "server_ip": "bytes", "qname_wire": "bytes", "txid": "int", "qtype": "int"}},
            "dns.rx": {"origin": "network", "fields": {"payload": "bytes"}},
            "dns.rx_parsed": {"origin": "network", "fields": {"raw_msg": "bytes"}},
            "dns.retry_tmr": {"origin": "timer", "fields": {}},
            "dns.ttl_tmr": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "tx_ip": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes"}},
            "dns_parsed": {"fields": {"txid": "int", "raw_msg": "bytes"}},
            "dns_resolved": {"fields": {"qname_wire": "bytes", "ip": "bytes", "ttl_s": "int", "qtype": "int", "rdata_off": "int", "raw_msg": "bytes"}},
            "dns_truncated": {"fields": {"qname_wire": "bytes", "server_ip": "bytes", "src_ip": "bytes", "txid": "int", "qtype": "int"}},
            "dns_failed": {"fields": {"qname_wire": "bytes"}},
        },
        "timers": {
            "retry_timer": {"event": "dns.retry_tmr"},
            "ttl_timer": {"event": "dns.ttl_tmr"},
        },
        "transitions": [
            B.rule("DNS.RESOLVE_IDLE", "IDLE", "QUERYING", "dns.resolve",
                   valid_resolve_ev,
                   [B.act_set("src_ip", B.b_slice(B.ev("src_ip"), 0, 16)),
                    B.act_set("server_ip", B.b_slice(B.ev("server_ip"), 0, 16)),
                    B.act_set("qname_wire", B.b_slice(B.ev("qname_wire"), 0, 255)),
                    B.act_set("txid", B.ev("txid")),
                    B.act_set("qtype", B.ev("qtype")),
                    B.act_set("retries", 0),
                    B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip", src_ip=B.b_slice(B.ev("src_ip"), 0, 16), dst_ip=B.b_slice(B.ev("server_ip"), 0, 16),
                               proto=17, payload=udp_q_start)],
                   ["CTRL.DNS"]),
            B.rule("DNS.RESOLVE_CACHE_HIT", "CACHED", "CACHED", "dns.resolve",
                   cache_hit_cond,
                   [B.act_emit("dns_resolved", qname_wire=B.var("qname_wire"), ip=B.var("resolved_ip"),
                               ttl_s=B.var("ttl_s"), qtype=B.var("qtype"), rdata_off=0, raw_msg=B.bytes_lit([]))],
                   ["CTRL.DNS"]),
            B.rule("DNS.RESOLVE_CACHE_REPLACE", "CACHED", "QUERYING", "dns.resolve",
                   B.and_(valid_resolve_ev, B.not_(cache_hit_cond)),
                   [B.act_cancel("ttl_timer"),
                    B.act_set("src_ip", B.b_slice(B.ev("src_ip"), 0, 16)),
                    B.act_set("server_ip", B.b_slice(B.ev("server_ip"), 0, 16)),
                    B.act_set("qname_wire", B.b_slice(B.ev("qname_wire"), 0, 255)),
                    B.act_set("txid", B.ev("txid")),
                    B.act_set("qtype", B.ev("qtype")),
                    B.act_set("retries", 0),
                    B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip", src_ip=B.b_slice(B.ev("src_ip"), 0, 16), dst_ip=B.b_slice(B.ev("server_ip"), 0, 16),
                               proto=17, payload=udp_q_start)],
                   ["CTRL.DNS"]),
            B.rule("DNS.RX_ERR_RCODE", "QUERYING", "IDLE", "dns.rx",
                   B.and_(rx_hdr_ok, B.ne_(rcode, 0)),
                   [B.act_cancel("retry_timer"), B.act_set("retries", 0),
                    B.act_emit("dns_failed", qname_wire=B.var("qname_wire"))],
                   ["CTRL.DNS"]),
            B.rule("DNS.RX_TRUNCATED", "QUERYING", "QUERYING", "dns.rx",
                   B.and_(rx_hdr_ok, B.eq_(rcode, 0), tc_flag),
                   [B.act_set("retries", 3),
                    B.act_arm("retry_timer", 5000),
                    B.act_emit("dns_truncated", qname_wire=B.var("qname_wire"), server_ip=B.var("server_ip"),
                               src_ip=B.var("src_ip"), txid=B.var("txid"), qtype=B.var("qtype"))],
                   ["CTRL.DNS"]),
            B.rule("DNS.RX_SCAN_OK", "QUERYING", "QUERYING", "dns.rx",
                   B.and_(rx_hdr_ok, B.eq_(rcode, 0), B.not_(tc_flag)),
                   [*scan_dns_acts,
                    B.act_emit("dns_parsed", txid=B.var("txid"), raw_msg=B.b_slice(msg, 0, 1500))],
                   ["CTRL.DNS"]),
            B.rule("DNS.RX_BAD", "QUERYING", "QUERYING", "dns.rx", B.not_(rx_hdr_ok), [], ["CTRL.DNS"]),
            B.rule("DNS.PARSED_HIT", "QUERYING", "CACHED", "dns.rx_parsed",
                   B.eq_(B.var("_rr_found"), 1),
                   [B.act_cancel("retry_timer"),
                    B.act_set("resolved_ip", B.b_slice(B.var("_rr_ip"), 0, 255)),
                    B.act_set("ttl_s", B.max_(1, B.min_(86400, B.var("_rr_ttl")))),
                    B.act_arm("ttl_timer", ttl_ms_e),
                    B.act_emit("dns_resolved", qname_wire=B.var("qname_wire"), ip=B.var("resolved_ip"),
                               ttl_s=B.var("ttl_s"), qtype=B.var("qtype"),
                               rdata_off=B.var("_rr_rdata_off"), raw_msg=B.b_slice(B.ev("raw_msg"), 0, 1500))],
                   ["CTRL.DNS"]),
            B.rule("DNS.PARSED_NODATA", "QUERYING", "IDLE", "dns.rx_parsed",
                   B.ne_(B.var("_rr_found"), 1),
                   [B.act_cancel("retry_timer"), B.act_set("retries", 0),
                    B.act_emit("dns_failed", qname_wire=B.var("qname_wire"))],
                   ["CTRL.DNS"]),
            *[B.rule(f"DNS.PARSED_NOOP_{st}", st, st, "dns.rx_parsed", True, [], ["CTRL.DNS"])
              for st in ("IDLE", "CACHED")],
            B.rule("DNS.RETRY", "QUERYING", "QUERYING", "dns.retry_tmr", B.lt_(B.var("retries"), 3),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)), B.act_arm("retry_timer", 1000),
                     B.act_emit("tx_ip", src_ip=B.var("src_ip"), dst_ip=B.var("server_ip"), proto=17, payload=udp_q_retry)],
                   ["CTRL.DNS"]),
            B.rule("DNS.TIMEOUT", "QUERYING", "IDLE", "dns.retry_tmr", B.ge_(B.var("retries"), 3),
                   [B.act_set("retries", 0), B.act_emit("dns_failed", qname_wire=B.var("qname_wire"))],
                   ["CTRL.DNS"]),
            B.rule("DNS.TTL_EXP", "CACHED", "IDLE", "dns.ttl_tmr", True,
                   [B.act_set("resolved_ip", B.bytes_lit([0, 0, 0, 0])), B.act_set("qname_wire", B.bytes_lit([]))],
                   ["CTRL.DNS"]),
            *[B.rule(f"DNS.RETRY_NOOP_{st}", st, st, "dns.retry_tmr", True, [], ["CTRL.DNS"])
              for st in ("IDLE", "CACHED")],
            *[B.rule(f"DNS.TTL_NOOP_{st}", st, st, "dns.ttl_tmr", True, [], ["CTRL.DNS"])
              for st in ("IDLE", "QUERYING")],
        ],
        "invariants": [
            B.inv("DNS.IPS", B.and_(
                B.le_(B.b_len(B.var("src_ip")), 16), B.le_(B.b_len(B.var("server_ip")), 16),
                B.le_(B.b_len(B.var("resolved_ip")), 256), B.le_(B.b_len(B.var("_rr_ip")), 256),
                B.le_(B.b_len(B.var("qname_wire")), 255),
            ), ["CTRL.DNS"]),
            B.inv("DNS.RETRIES", B.and_(B.ge_(B.var("retries"), 0), B.le_(B.var("retries"), 3)), ["CTRL.DNS"]),
            B.inv("DNS.QTYPE", B.and_(B.ge_(B.var("qtype"), 1), B.le_(B.var("qtype"), 33)), ["CTRL.DNS"]),
        ],
    }


def _eth_unicast6_frame(B, dst_mac, src_mac, ip6_pkt, vlan_tci=None):
    parts = [B.b_slice(dst_mac, 0, 6), B.b_slice(src_mac, 0, 6)]
    if vlan_tci is not None:
        parts.append(_vlan_hdr(B, vlan_tci))
    parts.extend([B.bytes_lit([0x86, 0xDD]), ip6_pkt])
    return B.b_concat(*parts)


def build_ndp_neighbor(B):
    reqs = {
        "L2.NDP": {"source": "spec/stack/l3-ipv6-ndp.md", "interpretation": "RFC 4861 NDP NUD cache & queue"},
        "L2.VLAN": {"source": "spec/stack/l2-arp-netif.md", "interpretation": "IEEE 802.1Q VLAN tagging"},
    }
    ip_e = B.ev("ip")
    mac_e = B.ev("mac")
    sip_e = B.ev("src_ip")
    smac_e = B.ev("src_mac")
    pkt_e = B.ev("pkt")
    vtci_e = B.ev("vlan_tci")
    sol_e = B.ev("solicited")

    is_mcast = B.eq_(B.u8(ip_e, 0), 255)
    resolve_len_ok = B.and_(
        B.eq_(B.b_len(ip_e), 16), B.eq_(B.b_len(sip_e), 16),
        B.eq_(B.b_len(smac_e), 6), B.le_(B.b_len(pkt_e), 1500),
        B.ge_(vtci_e, 0), B.le_(vtci_e, 65535),
    )
    learn_ok = B.and_(B.eq_(B.b_len(ip_e), 16), B.or_(B.eq_(B.b_len(mac_e), 6), B.eq_(B.b_len(mac_e), 0)))
    has_mac6 = B.eq_(B.b_len(mac_e), 6)
    updated_mac = B.ite_(has_mac6, B.b_slice(mac_e, 0, 6), B.var("mac"))
    clear_acts = [
        B.act_set("ip", B.bytes_lit([])),
        B.act_set("mac", B.bytes_lit([])),
        B.act_set("src_ip", B.bytes_lit([])),
        B.act_set("src_mac", B.bytes_lit([])),
        B.act_set("pending_pkt", B.bytes_lit([])),
        B.act_set("has_pending", False),
        B.act_set("retries", 0),
        B.act_set("vlan_tci", 0),
    ]

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "ndp-neighbor",
        "scope": {"terminal_states": [], "excluded": ["Proxy NDP", "Multiple queued packets per neighbor"]},
        "states": ["FREE", "INCOMPLETE", "REACHABLE", "STALE", "PROBE"],
        "initial_state": "FREE",
        "requirements": reqs,
        "variables": {
            "ip": {"type": "bytes", "initial": []},
            "mac": {"type": "bytes", "initial": []},
            "src_ip": {"type": "bytes", "initial": []},
            "src_mac": {"type": "bytes", "initial": []},
            "pending_pkt": {"type": "bytes", "initial": []},
            "retries": {"type": "int", "initial": 0},
            "vlan_tci": {"type": "int", "initial": 0},
            "has_pending": {"type": "bool", "initial": False},
        },
        "events": {
            "ndp.resolve_tx": {"origin": "application", "fields": {"ip": "bytes", "src_mac": "bytes", "src_ip": "bytes", "pkt": "bytes", "vlan_tci": "int"}},
            "ndp.learn": {"origin": "network", "fields": {"ip": "bytes", "mac": "bytes", "solicited": "bool"}},
            "tmr.retrans": {"origin": "timer", "fields": {}},
            "tmr.age": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "wire_tx": {"fields": {"frame": "bytes"}},
        },
        "timers": {
            "retrans_tmr": {"event": "tmr.retrans"},
            "age_tmr": {"event": "tmr.age"},
        },
        "transitions": [
            # ndp.resolve_tx
            B.rule("NDP.RESOLVE_MCAST", "FREE", "FREE", "ndp.resolve_tx",
                   B.and_(resolve_len_ok, is_mcast),
                   [B.act_emit("wire_tx", frame=_mcast6_eth_frame(B, ip_e, smac_e, pkt_e, vlan_tci=vtci_e)),
                    *clear_acts],
                   ["L2.NDP", "L2.VLAN"]),
            B.rule("NDP.RESOLVE_MISS", "FREE", "INCOMPLETE", "ndp.resolve_tx",
                   B.and_(resolve_len_ok, B.not_(is_mcast)),
                   [B.act_set("ip", B.b_slice(ip_e, 0, 16)),
                    B.act_set("mac", B.bytes_lit([])),
                    B.act_set("src_ip", B.b_slice(sip_e, 0, 16)),
                    B.act_set("src_mac", B.b_slice(smac_e, 0, 6)),
                    B.act_set("pending_pkt", pkt_e),
                    B.act_set("has_pending", True),
                    B.act_set("retries", 0),
                    B.act_set("vlan_tci", vtci_e),
                    B.act_emit("wire_tx", frame=_ndp_ns_frame(B, sip_e, smac_e, ip_e, include_sllao=True, vlan_tci=vtci_e)),
                    B.act_arm("retrans_tmr", 250)],
                   ["L2.NDP", "L2.VLAN"]),
            B.rule("NDP.RESOLVE_DROP_FREE", "FREE", "FREE", "ndp.resolve_tx", B.not_(resolve_len_ok), [], ["L2.NDP"]),
            B.rule("NDP.RESOLVE_QUEUE", "INCOMPLETE", "INCOMPLETE", "ndp.resolve_tx", resolve_len_ok,
                   [B.act_set("src_ip", B.b_slice(sip_e, 0, 16)),
                    B.act_set("src_mac", B.b_slice(smac_e, 0, 6)),
                    B.act_set("pending_pkt", pkt_e),
                    B.act_set("vlan_tci", vtci_e),
                    B.act_set("has_pending", True)],
                   ["L2.NDP", "L2.VLAN"]),
            B.rule("NDP.RESOLVE_DROP_INC", "INCOMPLETE", "INCOMPLETE", "ndp.resolve_tx", B.not_(resolve_len_ok), [], ["L2.NDP"]),
            B.rule("NDP.RESOLVE_HIT_REACHABLE", "REACHABLE", "REACHABLE", "ndp.resolve_tx", resolve_len_ok,
                   [B.act_set("src_ip", B.b_slice(sip_e, 0, 16)),
                    B.act_set("src_mac", B.b_slice(smac_e, 0, 6)),
                    B.act_emit("wire_tx", frame=_eth_unicast6_frame(B, B.var("mac"), smac_e, pkt_e, vlan_tci=vtci_e))],
                   ["L2.NDP", "L2.VLAN"]),
            B.rule("NDP.RESOLVE_DROP_REACH", "REACHABLE", "REACHABLE", "ndp.resolve_tx", B.not_(resolve_len_ok), [], ["L2.NDP"]),
            B.rule("NDP.RESOLVE_HIT_STALE", "STALE", "PROBE", "ndp.resolve_tx", resolve_len_ok,
                   [B.act_set("src_ip", B.b_slice(sip_e, 0, 16)),
                    B.act_set("src_mac", B.b_slice(smac_e, 0, 6)),
                    B.act_set("retries", 0),
                    B.act_set("vlan_tci", vtci_e),
                    B.act_emit("wire_tx", frame=_eth_unicast6_frame(B, B.var("mac"), smac_e, pkt_e, vlan_tci=vtci_e)),
                    B.act_emit("wire_tx", frame=_ndp_ns_frame(B, sip_e, smac_e, B.var("ip"), include_sllao=True, dst_ip16=B.var("ip"), dst_mac=B.var("mac"), vlan_tci=vtci_e)),
                    B.act_arm("retrans_tmr", 250)],
                   ["L2.NDP", "L2.VLAN"]),
            B.rule("NDP.RESOLVE_DROP_STALE", "STALE", "STALE", "ndp.resolve_tx", B.not_(resolve_len_ok), [], ["L2.NDP"]),
            B.rule("NDP.RESOLVE_HIT_PROBE", "PROBE", "PROBE", "ndp.resolve_tx", resolve_len_ok,
                   [B.act_emit("wire_tx", frame=_eth_unicast6_frame(B, B.var("mac"), smac_e, pkt_e, vlan_tci=vtci_e))],
                   ["L2.NDP", "L2.VLAN"]),
            B.rule("NDP.RESOLVE_DROP_PROBE", "PROBE", "PROBE", "ndp.resolve_tx", B.not_(resolve_len_ok), [], ["L2.NDP"]),
            # ndp.learn
            B.rule("NDP.LEARN_FREE", "FREE", "STALE", "ndp.learn", B.and_(learn_ok, has_mac6),
                   [B.act_set("ip", B.b_slice(ip_e, 0, 16)),
                    B.act_set("mac", B.b_slice(mac_e, 0, 6)),
                    B.act_set("src_ip", B.bytes_lit([])),
                    B.act_set("src_mac", B.bytes_lit([])),
                    B.act_set("pending_pkt", B.bytes_lit([])),
                    B.act_set("has_pending", False),
                    B.act_set("retries", 0),
                    B.act_set("vlan_tci", 0)],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_FREE_NOMAC", "FREE", "FREE", "ndp.learn", B.not_(B.and_(learn_ok, has_mac6)), [], ["L2.NDP"]),
            B.rule("NDP.LEARN_INC_PEND_SOL", "INCOMPLETE", "REACHABLE", "ndp.learn",
                   B.and_(learn_ok, has_mac6, B.var("has_pending"), sol_e),
                   [B.act_cancel("retrans_tmr"),
                    B.act_arm("age_tmr", 30000),
                    B.act_set("mac", B.b_slice(mac_e, 0, 6)),
                    B.act_set("retries", 0),
                    B.act_set("has_pending", False),
                    B.act_emit("wire_tx", frame=_eth_unicast6_frame(B, mac_e, B.var("src_mac"), B.var("pending_pkt"), vlan_tci=B.var("vlan_tci"))),
                    B.act_set("pending_pkt", B.bytes_lit([]))],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_INC_PEND_UNSOL", "INCOMPLETE", "STALE", "ndp.learn",
                   B.and_(learn_ok, has_mac6, B.var("has_pending"), B.not_(sol_e)),
                   [B.act_cancel("retrans_tmr"),
                    B.act_set("mac", B.b_slice(mac_e, 0, 6)),
                    B.act_set("retries", 0),
                    B.act_set("has_pending", False),
                    B.act_emit("wire_tx", frame=_eth_unicast6_frame(B, mac_e, B.var("src_mac"), B.var("pending_pkt"), vlan_tci=B.var("vlan_tci"))),
                    B.act_set("pending_pkt", B.bytes_lit([]))],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_INC_NOPEND_SOL", "INCOMPLETE", "REACHABLE", "ndp.learn",
                   B.and_(learn_ok, has_mac6, B.not_(B.var("has_pending")), sol_e),
                   [B.act_cancel("retrans_tmr"), B.act_arm("age_tmr", 30000),
                    B.act_set("mac", B.b_slice(mac_e, 0, 6)), B.act_set("retries", 0)],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_INC_NOPEND_UNSOL", "INCOMPLETE", "STALE", "ndp.learn",
                   B.and_(learn_ok, has_mac6, B.not_(B.var("has_pending")), B.not_(sol_e)),
                   [B.act_cancel("retrans_tmr"),
                    B.act_set("mac", B.b_slice(mac_e, 0, 6)), B.act_set("retries", 0)],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_INC_NOMAC", "INCOMPLETE", "INCOMPLETE", "ndp.learn", B.not_(B.and_(learn_ok, has_mac6)), [], ["L2.NDP"]),
            B.rule("NDP.LEARN_REACH_SOL", "REACHABLE", "REACHABLE", "ndp.learn", B.and_(learn_ok, sol_e),
                   [B.act_arm("age_tmr", 30000), B.act_set("mac", updated_mac), B.act_set("retries", 0)],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_REACH_UNSOL", "REACHABLE", "STALE", "ndp.learn", B.and_(learn_ok, B.not_(sol_e)),
                   [B.act_cancel("age_tmr"), B.act_set("mac", updated_mac), B.act_set("retries", 0)],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_REACH_DROP", "REACHABLE", "REACHABLE", "ndp.learn", B.not_(learn_ok), [], ["L2.NDP"]),
            B.rule("NDP.LEARN_STALE_SOL", "STALE", "REACHABLE", "ndp.learn", B.and_(learn_ok, sol_e),
                   [B.act_arm("age_tmr", 30000), B.act_set("mac", updated_mac), B.act_set("retries", 0)],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_STALE_UNSOL", "STALE", "STALE", "ndp.learn", B.and_(learn_ok, B.not_(sol_e)),
                   [B.act_set("mac", updated_mac), B.act_set("retries", 0)],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_STALE_DROP", "STALE", "STALE", "ndp.learn", B.not_(learn_ok), [], ["L2.NDP"]),
            B.rule("NDP.LEARN_PROBE_SOL", "PROBE", "REACHABLE", "ndp.learn", B.and_(learn_ok, sol_e),
                   [B.act_cancel("retrans_tmr"), B.act_arm("age_tmr", 30000),
                    B.act_set("mac", updated_mac), B.act_set("retries", 0)],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_PROBE_UNSOL", "PROBE", "STALE", "ndp.learn", B.and_(learn_ok, B.not_(sol_e)),
                   [B.act_cancel("retrans_tmr"), B.act_set("mac", updated_mac), B.act_set("retries", 0)],
                   ["L2.NDP"]),
            B.rule("NDP.LEARN_PROBE_DROP", "PROBE", "PROBE", "ndp.learn", B.not_(learn_ok), [], ["L2.NDP"]),
            # timers
            B.rule("NDP.RETRANS_INC", "INCOMPLETE", "INCOMPLETE", "tmr.retrans", B.lt_(B.var("retries"), 3),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)),
                    B.act_arm("retrans_tmr", 250),
                    B.act_emit("wire_tx", frame=_ndp_ns_frame(B, B.var("src_ip"), B.var("src_mac"), B.var("ip"), include_sllao=True, vlan_tci=B.var("vlan_tci")))],
                   ["L2.NDP"]),
            B.rule("NDP.FAIL_INC", "INCOMPLETE", "FREE", "tmr.retrans", B.ge_(B.var("retries"), 3),
                   clear_acts, ["L2.NDP"]),
            B.rule("NDP.RETRANS_PROBE", "PROBE", "PROBE", "tmr.retrans", B.lt_(B.var("retries"), 3),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)),
                    B.act_arm("retrans_tmr", 250),
                    B.act_emit("wire_tx", frame=_ndp_ns_frame(B, B.var("src_ip"), B.var("src_mac"), B.var("ip"), include_sllao=True, dst_ip16=B.var("ip"), dst_mac=B.var("mac"), vlan_tci=B.var("vlan_tci")))],
                   ["L2.NDP"]),
            B.rule("NDP.FAIL_PROBE", "PROBE", "FREE", "tmr.retrans", B.ge_(B.var("retries"), 3),
                   clear_acts, ["L2.NDP"]),
            *[B.rule(f"NDP.RETRANS_NOOP_{st}", st, st, "tmr.retrans", True, [], ["L2.NDP"])
              for st in ("FREE", "REACHABLE", "STALE")],
            B.rule("NDP.AGE_REACHABLE", "REACHABLE", "STALE", "tmr.age", True, [], ["L2.NDP"]),
            *[B.rule(f"NDP.AGE_NOOP_{st}", st, st, "tmr.age", True, [], ["L2.NDP"])
              for st in ("FREE", "INCOMPLETE", "STALE", "PROBE")],
        ],
        "invariants": [
            B.inv("NDP.LEN", B.and_(
                B.le_(B.b_len(B.var("ip")), 16),
                B.le_(B.b_len(B.var("mac")), 6),
                B.le_(B.b_len(B.var("src_ip")), 16),
                B.le_(B.b_len(B.var("src_mac")), 6),
                B.le_(B.b_len(B.var("pending_pkt")), 1500),
                B.ge_(B.var("retries"), 0), B.le_(B.var("retries"), 3),
                B.ge_(B.var("vlan_tci"), 0), B.le_(B.var("vlan_tci"), 65535),
            ), ["L2.NDP", "L2.VLAN"]),
        ],
    }


def build_ipv6_reass(B):
    reqs = {"L3.REASS6": {"source": "spec/stack/l3-ipv6-ndp.md", "interpretation": "RFC 8200 s4.5 / RFC 5722 multi-fragment IPv6 reassembly (up to 6528 B, 3 OOO holding slots)"}}
    sip = B.ev("src_ip")
    dip = B.ev("dst_ip")
    fid = B.ev("frag_id")
    nh = B.ev("next_hdr")
    foff = B.ev("frag_off")
    mf = B.ev("mf")
    hdr_e = B.b_slice(B.ev("hdr"), 0, 40)
    pay = B.b_slice(B.ev("payload"), 0, 1500)

    lx = B.b_len(pay)
    fend = B.add_(foff, lx)
    align_ok = B.or_(B.not_(mf), B.eq_(lx, B.u16_align8_floor(lx)))
    valid_in = B.and_(
        B.eq_(B.b_len(sip), 16), B.eq_(B.b_len(dip), 16),
        B.le_(B.b_len(B.ev("hdr")), 40),
        B.ge_(lx, 1), B.le_(lx, 1500),
        B.ge_(foff, 0), B.le_(fend, 6528), align_ok,
    )
    clear_acts = [
        B.act_cancel("reass_tmr"),
        B.act_set("src_ip", B.bytes_lit([])),
        B.act_set("dst_ip", B.bytes_lit([])),
        B.act_set("frag_id", 0),
        B.act_set("next_hdr", 0),
        B.act_set("hdr", B.bytes_lit([])),
        B.act_set("buf", B.bytes_lit([])),
        B.act_set("s0", B.bytes_lit([])),
        B.act_set("s1", B.bytes_lit([])),
        B.act_set("s2", B.bytes_lit([])),
        B.act_set("o0", -1),
        B.act_set("o1", -1),
        B.act_set("o2", -1),
        B.act_set("have_last", False),
        B.act_set("total_len", 0),
        B.act_set("_hit", False),
    ]

    blen = B.b_len(B.var("buf"))
    ov_buf = B.and_(B.gt_(blen, 0), B.lt_(foff, blen))
    l0, l1, l2 = B.b_len(B.var("s0")), B.b_len(B.var("s1")), B.b_len(B.var("s2"))
    o0, o1, o2 = B.var("o0"), B.var("o1"), B.var("o2")
    ov0 = B.and_(B.ge_(o0, 0), B.gt_(l0, 0), B.lt_(foff, B.add_(o0, l0)), B.lt_(o0, fend))
    ov1 = B.and_(B.ge_(o1, 0), B.gt_(l1, 0), B.lt_(foff, B.add_(o1, l1)), B.lt_(o1, fend))
    ov2 = B.and_(B.ge_(o2, 0), B.gt_(l2, 0), B.lt_(foff, B.add_(o2, l2)), B.lt_(o2, fend))
    ov_any = B.or_(ov_buf, ov0, ov1, ov2)

    ingest_acts = [
        B.act_set("hdr", B.ite_(B.eq_(foff, 0), hdr_e, B.var("hdr"))),
        B.act_set("have_last", B.or_(B.var("have_last"), B.not_(mf))),
        B.act_set("total_len", B.ite_(B.not_(mf), B.min_(6528, fend), B.var("total_len"))),
        B.act_set("buf", B.ite_(B.eq_(foff, B.b_len(B.var("buf"))),
                                B.b_slice(B.b_concat(B.var("buf"), pay), 0, 6528),
                                B.var("buf"))),
        B.act_set("s0", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.lt_(B.var("o0"), 0)),
                               pay, B.var("s0"))),
        B.act_set("o0", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.lt_(B.var("o0"), 0)),
                               foff, B.var("o0"))),
        B.act_set("s1", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.ne_(B.var("o0"), foff), B.lt_(B.var("o1"), 0)),
                               pay, B.var("s1"))),
        B.act_set("o1", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.ne_(B.var("o0"), foff), B.lt_(B.var("o1"), 0)),
                               foff, B.var("o1"))),
        B.act_set("s2", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.ne_(B.var("o0"), foff), B.ne_(B.var("o1"), foff), B.lt_(B.var("o2"), 0)),
                               pay, B.var("s2"))),
        B.act_set("o2", B.ite_(B.and_(B.gt_(foff, B.b_len(B.var("buf"))), B.ne_(B.var("o0"), foff), B.ne_(B.var("o1"), foff), B.lt_(B.var("o2"), 0)),
                               foff, B.var("o2"))),
    ]
    for _ in range(3):
        for idx in (0, 1, 2):
            ingest_acts.extend([
                B.act_set("_hit", B.eq_(B.var(f"o{idx}"), B.b_len(B.var("buf")))),
                B.act_set("buf", B.ite_(B.var("_hit"), B.b_slice(B.b_concat(B.var("buf"), B.var(f"s{idx}")), 0, 6528), B.var("buf"))),
                B.act_set(f"s{idx}", B.ite_(B.var("_hit"), B.bytes_lit([]), B.var(f"s{idx}"))),
                B.act_set(f"o{idx}", B.ite_(B.var("_hit"), -1, B.var(f"o{idx}"))),
            ])
    ingest_acts.append(
        B.act_emit("reass6_check", src_ip=B.var("src_ip"), dst_ip=B.var("dst_ip"),
                   frag_id=B.var("frag_id"), next_hdr=B.var("next_hdr"))
    )

    done_cond = B.and_(
        B.var("have_last"),
        B.gt_(B.var("total_len"), 0),
        B.eq_(B.b_len(B.var("buf")), B.var("total_len")),
    )
    buf_v = B.var("buf")
    tmo_pre = B.b_concat(B.var("hdr"), B.b_slice(buf_v, 0, B.min_(56, B.b_len(buf_v))))

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "ipv6-reass",
        "scope": {"terminal_states": [], "excluded": ["Datagrams > 6528 bytes or > 3 simultaneous non-contiguous OOO holes"]},
        "states": ["IDLE", "COLLECTING"],
        "initial_state": "IDLE",
        "requirements": reqs,
        "variables": {
            "src_ip": {"type": "bytes", "initial": []},
            "dst_ip": {"type": "bytes", "initial": []},
            "frag_id": {"type": "int", "initial": 0},
            "next_hdr": {"type": "int", "initial": 0},
            "hdr": {"type": "bytes", "initial": []},
            "buf": {"type": "bytes", "initial": []},
            "s0": {"type": "bytes", "initial": []},
            "s1": {"type": "bytes", "initial": []},
            "s2": {"type": "bytes", "initial": []},
            "o0": {"type": "int", "initial": -1},
            "o1": {"type": "int", "initial": -1},
            "o2": {"type": "int", "initial": -1},
            "have_last": {"type": "bool", "initial": False},
            "total_len": {"type": "int", "initial": 0},
            "_hit": {"type": "bool", "initial": False},
        },
        "events": {
            "reass6.frag": {"origin": "network", "fields": {
                "src_ip": "bytes", "dst_ip": "bytes", "frag_id": "int", "next_hdr": "int",
                "frag_off": "int", "mf": "bool", "hdr": "bytes", "payload": "bytes",
            }},
            "reass6.check": {"origin": "network", "fields": {}},
            "tmr.reass": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "reass6_check": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "frag_id": "int", "next_hdr": "int"}},
            "reassembled": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "next_hdr": "int", "payload": "bytes", "orig_hdr": "bytes"}},
            "reass6_tmo": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "orig_prefix": "bytes"}},
        },
        "timers": {"reass_tmr": {"event": "tmr.reass"}},
        "transitions": [
            B.rule("REASS6.ATOMIC", "IDLE", "IDLE", "reass6.frag",
                   B.and_(valid_in, B.eq_(foff, 0), B.not_(mf)),
                   [B.act_emit("reassembled", src_ip=B.b_slice(sip, 0, 16), dst_ip=B.b_slice(dip, 0, 16),
                               next_hdr=nh, payload=pay, orig_hdr=hdr_e)],
                   ["L3.REASS6"]),
            B.rule("REASS6.START", "IDLE", "COLLECTING", "reass6.frag",
                   B.and_(valid_in, B.or_(B.gt_(foff, 0), mf)),
                   [B.act_set("src_ip", B.b_slice(sip, 0, 16)),
                    B.act_set("dst_ip", B.b_slice(dip, 0, 16)),
                    B.act_set("frag_id", fid),
                    B.act_set("next_hdr", nh),
                    B.act_set("hdr", B.ite_(B.eq_(foff, 0), hdr_e, B.bytes_lit([]))),
                    B.act_set("buf", B.ite_(B.eq_(foff, 0), pay, B.bytes_lit([]))),
                    B.act_set("s0", B.ite_(B.gt_(foff, 0), pay, B.bytes_lit([]))),
                    B.act_set("o0", B.ite_(B.gt_(foff, 0), foff, -1)),
                    B.act_set("s1", B.bytes_lit([])),
                    B.act_set("o1", -1),
                    B.act_set("s2", B.bytes_lit([])),
                    B.act_set("o2", -1),
                    B.act_set("have_last", B.not_(mf)),
                    B.act_set("total_len", B.ite_(B.not_(mf), B.min_(6528, fend), 0)),
                    B.act_arm("reass_tmr", 5000)],
                   ["L3.REASS6"]),
            B.rule("REASS6.IDLE_DROP", "IDLE", "IDLE", "reass6.frag", B.not_(valid_in), [], ["L3.REASS6"]),
            B.rule("REASS6.DROP_OVERLAP", "COLLECTING", "IDLE", "reass6.frag",
                   B.and_(valid_in, ov_any),
                   clear_acts,
                   ["L3.REASS6"]),
            B.rule("REASS6.FRAG_INGEST", "COLLECTING", "COLLECTING", "reass6.frag",
                   B.and_(valid_in, B.not_(ov_any)),
                   ingest_acts,
                   ["L3.REASS6"]),
            B.rule("REASS6.DROP_INVALID", "COLLECTING", "IDLE", "reass6.frag",
                   B.not_(valid_in),
                   clear_acts,
                   ["L3.REASS6"]),
            B.rule("REASS6.CHECK_COMPLETE", "COLLECTING", "IDLE", "reass6.check",
                   done_cond,
                   [B.act_emit("reassembled", src_ip=B.var("src_ip"), dst_ip=B.var("dst_ip"),
                               next_hdr=B.var("next_hdr"), payload=B.b_slice(buf_v, 0, 6528), orig_hdr=B.var("hdr")),
                    *clear_acts],
                   ["L3.REASS6"]),
            B.rule("REASS6.CHECK_MORE", "COLLECTING", "COLLECTING", "reass6.check",
                   B.not_(done_cond), [], ["L3.REASS6"]),
            B.rule("REASS6.CHECK_IDLE", "IDLE", "IDLE", "reass6.check", True, [], ["L3.REASS6"]),
            B.rule("REASS6.TIMEOUT_NOTIFY", "COLLECTING", "IDLE", "tmr.reass",
                   B.eq_(B.b_len(B.var("hdr")), 40),
                   [B.act_emit("reass6_tmo", src_ip=B.var("src_ip"), dst_ip=B.var("dst_ip"), orig_prefix=tmo_pre),
                    *clear_acts],
                   ["L3.REASS6"]),
            B.rule("REASS6.TIMEOUT_SILENT", "COLLECTING", "IDLE", "tmr.reass",
                   B.not_(B.eq_(B.b_len(B.var("hdr")), 40)),
                   clear_acts,
                   ["L3.REASS6"]),
            B.rule("REASS6.TMO_IDLE", "IDLE", "IDLE", "tmr.reass", True, [], ["L3.REASS6"]),
        ],
        "invariants": [
            B.inv("REASS6.LEN", B.and_(
                B.le_(B.b_len(B.var("src_ip")), 16),
                B.le_(B.b_len(B.var("dst_ip")), 16),
                B.le_(B.b_len(B.var("hdr")), 40),
                B.le_(B.b_len(B.var("buf")), 6528),
                B.le_(B.b_len(B.var("s0")), 1500),
                B.le_(B.b_len(B.var("s1")), 1500),
                B.le_(B.b_len(B.var("s2")), 1500),
            ), ["L3.REASS6"]),
            B.inv("REASS6.OFFS", B.and_(
                B.ge_(B.var("o0"), -1), B.ge_(B.var("o1"), -1), B.ge_(B.var("o2"), -1),
                B.ge_(B.var("total_len"), 0), B.le_(B.var("total_len"), 6528),
            ), ["L3.REASS6"]),
        ],
    }


def build_ipv6_icmpv6(B):
    reqs = {
        "L2.NDP": {"source": "spec/stack/l3-ipv6-ndp.md", "interpretation": "RFC 4861 NDP NS/NA/RA/Redirect wire handling"},
        "L2.VLAN": {"source": "spec/stack/l2-arp-netif.md", "interpretation": "IEEE 802.1Q VLAN tagging"},
        "L3.IP6": {"source": "spec/stack/l3-ipv6-ndp.md", "interpretation": "RFC 8200 IPv6 RX/TX/ExtHdr/routing/fragmentation"},
        "L3.ICMP6": {"source": "spec/stack/l3-ipv6-ndp.md", "interpretation": "RFC 4443/8201 ICMPv6 Echo/Unreach/ParamProb/TMO/PTB"},
        "L3.SLAAC": {"source": "spec/stack/l3-ipv6-ndp.md", "interpretation": "RFC 4862/8106 SLAAC EUI-64/DAD/RDNSS/dual-GUA lifetimes"},
        "L3.RAW": {"source": "spec/stack/l2-arp-netif.md", "interpretation": "Raw IPv6 RX/TX"},
    }
    zeros16 = B.bytes_lit([0] * 16)
    zeros8 = B.bytes_lit([0] * 8)
    zeros6 = B.bytes_lit([0] * 6)
    all_nodes = B.bytes_lit([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    vlan_tci6 = B.ite_(B.gt_(B.var("vlan_id"), 0), B.add_(B.mul_(B.var("vlan_pcp"), 8192), B.var("vlan_id")), 0)

    f = B.ev("frame")
    flen = B.b_len(f)
    plen = B.u16be(f, 18)
    nh = B.u8(f, 20)
    hlim = B.u8(f, 21)
    sip = B.b_slice(f, 22, 16)
    dst = B.b_slice(f, 38, 16)
    l4 = B.b_slice(f, 54, plen)

    ll_v = B.var("ll_ip")
    gua_v = B.var("gua_ip")
    gua2_v = B.var("gua2_ip")
    dad_v = B.var("dad_state")
    gua_st_v = B.var("gua_state")
    gua2_st_v = B.var("gua2_state")
    ll_active = B.and_(B.eq_(dad_v, 2), B.ne_(ll_v, zeros16))
    gua_active = B.and_(B.eq_(dad_v, 2), B.ge_(gua_st_v, 2), B.le_(gua_st_v, 3), B.ne_(gua_v, zeros16))
    gua2_active = B.and_(B.eq_(dad_v, 2), B.ge_(gua2_st_v, 2), B.le_(gua2_st_v, 3), B.ne_(gua2_v, zeros16))
    dst_is_ll = B.and_(ll_active, B.eq_(dst, ll_v))
    dst_is_gua = B.and_(gua_active, B.eq_(dst, gua_v))
    dst_is_gua2 = B.and_(gua2_active, B.eq_(dst, gua2_v))
    dst_ok = B.or_(
        dst_is_ll, dst_is_gua, dst_is_gua2, B.eq_(dst, all_nodes),
        B.and_(B.ne_(ll_v, zeros16), B.ne_(dad_v, 3), B.eq_(dst, _sol_node_mcast(B, ll_v))),
        B.and_(B.ne_(gua_v, zeros16), B.ne_(dad_v, 3), B.eq_(dst, _sol_node_mcast(B, gua_v))),
        B.and_(B.ne_(gua2_v, zeros16), B.ne_(dad_v, 3), B.eq_(dst, _sol_node_mcast(B, gua2_v))),
        B.and_(B.var("mc0_active"), B.eq_(dst, B.var("mcast6_0"))),
        B.and_(B.var("mc1_active"), B.eq_(dst, B.var("mcast6_1"))),
    )
    base_ok = B.and_(B.ge_(flen, 54), B.eq_(B.u8_hi_nibble(B.u8(f, 14)), 6), B.ge_(flen, B.add_(54, plen)), dst_ok)

    # RX rules guards
    is_exthdr = B.or_(B.eq_(nh, 0), B.eq_(nh, 43), B.eq_(nh, 60))
    g_exthdr = B.and_(base_ok, is_exthdr)
    g_frag = B.and_(base_ok, B.eq_(nh, 44), B.ge_(plen, 8))
    g_udp = B.and_(base_ok, B.eq_(nh, 17), _udp_valid(B, sip, dst, l4, require_csum=True))
    g_tcp = B.and_(base_ok, B.eq_(nh, 6), _tcp_valid(B, sip, dst, l4))
    icmp6_ok = B.and_(base_ok, B.eq_(nh, 58), B.ge_(plen, 4), B.eq_(_csum_pseudo(B, sip, dst, 58, l4), 0))

    mtype = B.u8(f, 54)
    mcode = B.u8(f, 55)
    have_unicast_src = B.or_(B.ne_(ll_v, zeros16), B.ne_(gua_v, zeros16), B.ne_(gua2_v, zeros16))
    g_echo = B.and_(icmp6_ok, B.eq_(mtype, 128), B.eq_(mcode, 0), B.ge_(plen, 8), have_unicast_src)
    g_ptb_raw = B.and_(icmp6_ok, B.eq_(mtype, 2), B.eq_(mcode, 0), B.ge_(plen, 8))
    ptb_dest_cond = B.and_(B.ge_(plen, 48), B.eq_(B.u8_hi_nibble(B.u8(f, 62)), 6), B.ne_(B.b_slice(f, 86, 16), zeros16))
    g_ptb_dest = B.and_(g_ptb_raw, ptb_dest_cond)
    g_ptb_if = B.and_(g_ptb_raw, B.not_(ptb_dest_cond))
    g_mld_query = B.and_(icmp6_ok, B.eq_(mtype, 130), B.eq_(mcode, 0), B.eq_(hlim, 1), B.ge_(plen, 24))

    ns_base = B.and_(icmp6_ok, B.eq_(mtype, 135), B.eq_(mcode, 0), B.eq_(hlim, 255), B.ge_(plen, 24))
    ndp_tgt = B.b_slice(f, 62, 16)
    dad_match_ns = B.and_(B.eq_(dad_v, 1), B.eq_(ndp_tgt, B.var("_dad_tgt")), B.eq_(sip, zeros16))
    ns_tgt_ours = B.or_(
        B.and_(ll_active, B.eq_(ndp_tgt, ll_v)),
        B.and_(gua_active, B.eq_(ndp_tgt, gua_v)),
        B.and_(gua2_active, B.eq_(ndp_tgt, gua2_v)),
    )
    g_ns_dad = B.and_(ns_base, dad_match_ns)
    g_ns_defend = B.and_(ns_base, B.not_(dad_match_ns), ns_tgt_ours, B.eq_(sip, zeros16))
    g_ns_reply = B.and_(ns_base, B.not_(dad_match_ns), ns_tgt_ours, B.ne_(sip, zeros16))

    na_base = B.and_(icmp6_ok, B.eq_(mtype, 136), B.eq_(mcode, 0), B.eq_(hlim, 255), B.ge_(plen, 24))
    dad_match_na = B.and_(B.eq_(dad_v, 1), B.eq_(ndp_tgt, B.var("_dad_tgt")))
    g_na_dad = B.and_(na_base, dad_match_na)
    g_na_learn = B.and_(na_base, B.not_(dad_match_na))

    is_ll_addr = lambda a: B.and_(B.eq_(B.u8(a, 0), 0xFE), B.ge_(B.u8(a, 1), 0x80), B.lt_(B.u8(a, 1), 0xC0))
    redir_tgt = B.b_slice(f, 62, 16)
    redir_dst = B.b_slice(f, 78, 16)
    g_redirect = B.and_(
        icmp6_ok, B.eq_(mtype, 137), B.eq_(mcode, 0), B.eq_(hlim, 255), B.ge_(plen, 40),
        is_ll_addr(sip), B.or_(B.eq_(sip, B.var("gateway6")), B.eq_(B.var("gateway6"), zeros16)),
        B.ne_(B.u8(redir_dst, 0), 255),
        B.or_(B.eq_(redir_tgt, redir_dst), is_ll_addr(redir_tgt)),
    )
    redir_gw = B.ite_(B.eq_(redir_tgt, redir_dst), zeros16, redir_tgt)
    redir_use_rt0 = B.or_(B.eq_(B.var("rt0_plen"), 0), B.eq_(B.var("rt0_net"), redir_dst))
    redir_tllao = B.ite_(B.and_(B.ge_(plen, 48), B.eq_(B.u8(f, 94), 2), B.eq_(B.u8(f, 95), 1)), B.b_slice(f, 96, 6), B.bytes_lit([]))

    ra_base = B.and_(icmp6_ok, B.eq_(mtype, 134), B.eq_(mcode, 0), B.eq_(hlim, 255), B.ge_(plen, 16))
    ra_end = B.add_(54, plen)
    ra_m_flag = _u8_has_bit(B, B.u8(f, 59), 128)
    ra_o_flag = _u8_has_bit(B, B.u8(f, 59), 64)
    ra_has_pio = B.ne_(B.var("_ra_pio"), zeros16)
    ra_bind_cond = B.and_(B.eq_(B.var("gua_plen"), 0), B.ne_(dad_v, 3), ra_has_pio)
    ra_bind2_cond = B.and_(B.ne_(B.var("gua_plen"), 0), B.eq_(B.var("gua2_plen"), 0), B.eq_(dad_v, 2), ra_has_pio)
    ra_dhcp_want = B.and_(B.ne_(dad_v, 3), B.ne_(ll_v, zeros16), B.or_(B.ev("m_flag"), B.ev("o_flag")))
    g_rx_valid = B.or_(
        g_exthdr, g_frag, g_udp, g_tcp, g_echo, g_ptb_dest, g_ptb_if, g_mld_query,
        g_ns_dad, g_ns_defend, g_ns_reply, g_na_dad, g_na_learn, g_redirect,
        ra_base,
    )

    # Bounded RA option scan actions (6 iterations) -> _ra_sllao, _ra_pio, _ra_pref_s, _ra_valid_s, _ra_rdnss
    ro_v = B.var("_ra_off")
    re_v = B.var("_ra_end")
    rk_v = B.var("_ra_k")
    rl_v = B.var("_ra_l")
    in_ra = B.lt_(ro_v, re_v)
    ra_step = B.ite_(B.not_(in_ra), 0, B.ite_(B.le_(rl_v, 0), B.sub_(re_v, ro_v), B.min_(B.sub_(re_v, ro_v), B.mul_(rl_v, 8))))
    is_sllao_step = B.and_(in_ra, B.eq_(rk_v, 1), B.eq_(rl_v, 1), B.le_(B.add_(ro_v, 8), re_v))
    pio_cand_pfx = B.b_concat(B.b_slice(f, B.add_(ro_v, 16), 8), zeros8)
    is_pio_step = B.and_(
        in_ra, B.eq_(rk_v, 3), B.eq_(rl_v, 4), B.le_(B.add_(ro_v, 32), re_v),
        B.eq_(B.u8(f, B.add_(ro_v, 2)), 64), _u8_has_bit(B, B.u8(f, B.add_(ro_v, 3)), 64),
        B.or_(B.eq_(B.var("gua_plen"), 0), B.ne_(pio_cand_pfx, B.var("gua_prefix"))),
    )
    raw_val_e = B.u32be_int(f, B.add_(ro_v, 4))
    raw_prf_e = B.u32be_int(f, B.add_(ro_v, 8))
    bounded_prf_e = B.min_(600, B.ite_(B.ge_(raw_prf_e, 1), raw_prf_e, 600))
    bounded_val_e = B.ite_(B.ge_(raw_val_e, 1), B.min_(600, raw_val_e), bounded_prf_e)
    is_rdnss_step = B.and_(
        in_ra, B.eq_(rk_v, 25), B.ge_(rl_v, 3), B.le_(B.add_(ro_v, 24), re_v),
        B.gt_(B.u32be_int(f, B.add_(ro_v, 4)), 0),
    )
    scan_ra_acts = [
        B.act_set("_ra_off", 70),
        B.act_set("_ra_end", ra_end),
        B.act_set("_ra_sllao", B.bytes_lit([])),
        B.act_set("_ra_pio", zeros16),
        B.act_set("_ra_pref_s", 600),
        B.act_set("_ra_valid_s", 600),
        B.act_set("_ra_rdnss", zeros16),
    ]
    for _ in range(6):
        scan_ra_acts.extend([
            B.act_set("_ra_k", B.ite_(in_ra, B.u8(f, ro_v), 0)),
            B.act_set("_ra_l", B.ite_(in_ra, B.u8(f, B.add_(ro_v, 1)), 0)),
            B.act_set("_ra_sllao", B.ite_(is_sllao_step, B.b_slice(f, B.add_(ro_v, 2), 6), B.var("_ra_sllao"))),
            B.act_set("_ra_pio", B.ite_(is_pio_step, pio_cand_pfx, B.var("_ra_pio"))),
            B.act_set("_ra_pref_s", B.ite_(is_pio_step, bounded_prf_e, B.var("_ra_pref_s"))),
            B.act_set("_ra_valid_s", B.ite_(is_pio_step, bounded_val_e, B.var("_ra_valid_s"))),
            B.act_set("_ra_rdnss", B.ite_(is_rdnss_step, B.b_slice(f, B.add_(ro_v, 8), 16), B.var("_ra_rdnss"))),
            B.act_set("_ra_off", B.add_(ro_v, ra_step)),
        ])

    pref_ms_e = B.mul_(B.max_(1, B.var("_ra_pref_s")), 1000)
    valid_ms_e = B.mul_(B.max_(1, B.var("_ra_valid_s")), 1000)
    rdnss_update = B.act_set("dns_ip6", B.ite_(B.ne_(B.var("_ra_rdnss"), zeros16), B.var("_ra_rdnss"), B.var("dns_ip6")))

    # Bounded 4-layer Extension Header traversal actions
    eh_off = B.var("_eh_off")
    eh_nh = B.var("_eh_nh")
    eh_end = B.var("_eh_end")
    eh_err = B.var("_eh_err")
    eh_ooff = B.var("_eh_ooff")
    eh_oend = B.var("_eh_oend")
    eh_t = B.var("_eh_t")
    eh_l = B.var("_eh_l")
    eh_is_hbh_or_do = B.or_(B.eq_(eh_nh, 0), B.eq_(eh_nh, 60))
    eh_is_rt = B.eq_(eh_nh, 43)
    eh_active = B.and_(B.eq_(eh_err, 0), B.or_(eh_is_hbh_or_do, eh_is_rt))
    eh_hdr_len = B.mul_(B.add_(B.u8(f, B.add_(eh_off, 1)), 1), 8)
    eh_len_ok = B.and_(B.le_(B.add_(eh_off, 8), eh_end), B.le_(B.add_(eh_off, eh_hdr_len), eh_end))
    eh_rt_bad = B.and_(eh_active, eh_len_ok, eh_is_rt, B.gt_(B.u8(f, B.add_(eh_off, 3)), 0))
    eh_do_opt = B.and_(eh_active, eh_len_ok, eh_is_hbh_or_do)
    scan_exthdr_acts = [
        B.act_set("_eh_off", 54),
        B.act_set("_eh_nh", nh),
        B.act_set("_eh_end", B.add_(54, plen)),
        B.act_set("_eh_err", 0),
        B.act_set("_eh_ptr", 0),
    ]
    for _ in range(4):
        scan_exthdr_acts.extend([
            B.act_set("_eh_ptr", B.ite_(eh_rt_bad, B.sub_(B.add_(eh_off, 2), 14), B.var("_eh_ptr"))),
            B.act_set("_eh_err", B.ite_(B.and_(eh_active, B.not_(eh_len_ok)), -1, B.ite_(eh_rt_bad, 1, eh_err))),
            B.act_set("_eh_ooff", B.ite_(eh_do_opt, B.add_(eh_off, 2), 0)),
            B.act_set("_eh_oend", B.ite_(eh_do_opt, B.add_(eh_off, eh_hdr_len), 0)),
        ])
        for _ in range(2):
            opt_act = B.and_(eh_do_opt, B.eq_(eh_err, 0), B.lt_(eh_ooff, eh_oend))
            is_pad1 = B.and_(opt_act, B.eq_(eh_t, 0))
            opt_need2 = B.and_(opt_act, B.ne_(eh_t, 0), B.le_(B.add_(eh_ooff, 2), eh_oend))
            opt_fit = B.and_(opt_need2, B.le_(B.add_(eh_ooff, 2, eh_l), eh_oend))
            opt_trunc = B.and_(opt_act, B.ne_(eh_t, 0), B.not_(opt_fit))
            # Top 2 bits of unknown option type: 01 (64..127) -> silent drop; 10 (128..191) -> PP2; 11 (>=192) -> PP2 if unicast else drop
            opt_unk = B.and_(opt_fit, B.ne_(eh_t, 1), B.ne_(eh_t, 5), B.ge_(eh_t, 64))
            opt_drop = B.or_(
                opt_trunc,
                B.and_(opt_unk, B.lt_(eh_t, 128)),
                B.and_(opt_unk, B.ge_(eh_t, 192), B.eq_(B.u8(dst, 0), 255)),
            )
            opt_pp2 = B.and_(
                opt_unk,
                B.or_(B.lt_(eh_t, 192), B.ne_(B.u8(dst, 0), 255)),
            )
            scan_exthdr_acts.extend([
                B.act_set("_eh_t", B.ite_(opt_act, B.u8(f, eh_ooff), 0)),
                B.act_set("_eh_l", B.ite_(B.and_(opt_act, B.le_(B.add_(eh_ooff, 2), eh_oend)), B.u8(f, B.add_(eh_ooff, 1)), 0)),
                B.act_set("_eh_ptr", B.ite_(opt_pp2, B.sub_(eh_ooff, 14), B.var("_eh_ptr"))),
                B.act_set("_eh_err", B.ite_(opt_drop, -1, B.ite_(opt_pp2, 2, eh_err))),
                B.act_set("_eh_ooff", B.ite_(B.eq_(eh_err, 0), B.ite_(is_pad1, B.add_(eh_ooff, 1), B.ite_(opt_fit, B.add_(eh_ooff, 2, eh_l), eh_ooff)), eh_ooff)),
            ])
        adv_ok = B.and_(eh_active, eh_len_ok, B.eq_(eh_err, 0))
        scan_exthdr_acts.extend([
            B.act_set("_eh_t", B.ite_(adv_ok, B.u8(f, eh_off), eh_nh)),
            B.act_set("_eh_off", B.ite_(adv_ok, B.add_(eh_off, eh_hdr_len), eh_off)),
            B.act_set("_eh_nh", B.var("_eh_t")),
        ])

    # Post-Extension-Header event expressions (l3.rx_ext_done)
    ex_off = B.ev("l4_off")
    ex_nh = B.ev("eff_nh")
    ex_ek = B.ev("err_kind")
    ex_ep = B.ev("err_ptr")
    ex_end = B.add_(54, plen)
    ex_rem = B.sub_(ex_end, ex_off)
    ex_l4 = B.b_slice(f, ex_off, ex_rem)
    ex_base = B.and_(B.ge_(flen, 54), B.ge_(ex_off, 54), B.le_(ex_off, ex_end), B.le_(ex_end, flen))
    ex_pp = B.and_(B.ge_(flen, 54), B.ge_(flen, ex_end), B.or_(B.eq_(ex_ek, 1), B.eq_(ex_ek, 2)), have_unicast_src)
    ex_frag = B.and_(ex_base, B.eq_(ex_ek, 0), B.eq_(ex_nh, 44), B.ge_(ex_rem, 8))
    ex_udp = B.and_(ex_base, B.eq_(ex_ek, 0), B.eq_(ex_nh, 17), _udp_valid(B, sip, dst, ex_l4, require_csum=True))
    ex_tcp = B.and_(ex_base, B.eq_(ex_ek, 0), B.eq_(ex_nh, 6), _tcp_valid(B, sip, dst, ex_l4))
    ex_icmp6 = B.and_(ex_base, B.eq_(ex_ek, 0), B.eq_(ex_nh, 58), B.ge_(ex_rem, 4), B.eq_(_csum_pseudo(B, sip, dst, 58, ex_l4), 0))
    ex_echo = B.and_(ex_icmp6, B.eq_(B.u8(f, ex_off), 128), B.eq_(B.u8(f, B.add_(ex_off, 1)), 0), B.ge_(ex_rem, 8), have_unicast_src)
    ex_mld_q = B.and_(ex_icmp6, B.eq_(B.u8(f, ex_off), 130), B.eq_(B.u8(f, B.add_(ex_off, 1)), 0), B.eq_(hlim, 1), B.ge_(ex_rem, 24))
    ex_valid = B.or_(ex_pp, ex_frag, ex_udp, ex_tcp, ex_echo, ex_mld_q)

    pp_src = B.ite_(dst_is_gua, gua_v, B.ite_(dst_is_gua2, gua2_v, B.ite_(B.ne_(ll_v, zeros16), ll_v, B.ite_(B.ne_(gua_v, zeros16), gua_v, gua2_v))))
    pp_code = B.ite_(B.eq_(ex_ek, 1), 0, 2)
    pp_body = B.b_concat(B.pack32be(ex_ep), B.b_slice(f, 14, B.min_(96, B.add_(40, plen))))
    pp_reply = _eth_unicast6_frame(
        B, B.b_slice(f, 6, 6), B.var("local_mac"),
        _ipv6_build_pkt(B, pp_src, sip, 64, 58, _icmpv6_build_pkt(B, pp_src, sip, 4, pp_code, pp_body)),
        vlan_tci=vlan_tci6,
    )

    # Next-hop resolver helper for 16-byte destination expr `d`
    def compute_nh6(d):
        nh_rt0 = B.ite_(B.eq_(B.var("rt0_gw"), zeros16), B.b_slice(d, 0, 16), B.var("rt0_gw"))
        nh_rt1 = B.ite_(B.eq_(B.var("rt1_gw"), zeros16), B.b_slice(d, 0, 16), B.var("rt1_gw"))
        m0_128 = B.and_(B.eq_(B.var("rt0_plen"), 128), B.eq_(d, B.var("rt0_net")))
        m1_128 = B.and_(B.eq_(B.var("rt1_plen"), 128), B.eq_(d, B.var("rt1_net")))
        m0_64 = B.and_(B.eq_(B.var("rt0_plen"), 64), B.eq_(B.b_slice(d, 0, 8), B.b_slice(B.var("rt0_net"), 0, 8)))
        m1_64 = B.and_(B.eq_(B.var("rt1_plen"), 64), B.eq_(B.b_slice(d, 0, 8), B.b_slice(B.var("rt1_net"), 0, 8)))
        ll_onlink = B.and_(B.eq_(B.u8(d, 0), 0xFE), B.eq_(B.u8(d, 1), 0x80), B.eq_(B.b_slice(d, 2, 6), zeros6))
        gua_onlink = B.and_(B.eq_(B.var("gua_plen"), 64), B.eq_(B.b_slice(d, 0, 8), B.b_slice(B.var("gua_prefix"), 0, 8)))
        gua2_onlink = B.and_(B.eq_(B.var("gua2_plen"), 64), B.eq_(B.b_slice(d, 0, 8), B.b_slice(B.var("gua2_prefix"), 0, 8)))
        return B.ite_(
            B.eq_(B.u8(d, 0), 255), B.b_slice(d, 0, 16),
            B.ite_(m0_128, nh_rt0,
            B.ite_(m1_128, nh_rt1,
            B.ite_(m0_64, nh_rt0,
            B.ite_(m1_64, nh_rt1,
            B.ite_(B.or_(ll_onlink, gua_onlink, gua2_onlink), B.b_slice(d, 0, 16), B.var("gateway6")))))))

    # Per-destination PMTU6 cache lookup and update
    ptb_dst = B.b_slice(f, 86, 16)
    ptb_clamped = B.min_(1500, B.max_(B.u32be_int(f, 58), 1280))
    pmtu_hits = [B.eq_(B.var(f"pmtu{k}_dst"), ptb_dst) for k in range(4)]
    pmtu_emps = [B.eq_(B.var(f"pmtu{k}_dst"), zeros16) for k in range(4)]
    any_hit = B.or_(*pmtu_hits)
    any_emp = B.or_(*pmtu_emps)
    hit_idx = B.ite_(pmtu_hits[0], 0, B.ite_(pmtu_hits[1], 1, B.ite_(pmtu_hits[2], 2, 3)))
    emp_idx = B.ite_(pmtu_emps[0], 0, B.ite_(pmtu_emps[1], 1, B.ite_(pmtu_emps[2], 2, 3)))
    pmtu_wslot = B.ite_(any_hit, hit_idx, B.ite_(any_emp, emp_idx, B.var("pmtu_rr")))

    # TX expressions
    tx_sip = B.ev("src_ip")
    tx_dip = B.ev("dst_ip")
    tx_proto = B.ev("proto")
    tx_pay = B.ev("payload")
    tx_plen = B.b_len(tx_pay)
    is_dst_ll_or_mc = B.or_(
        B.and_(B.eq_(B.u8(tx_dip, 0), 0xFE), B.ge_(B.u8(tx_dip, 1), 0x80), B.lt_(B.u8(tx_dip, 1), 0xC0)),
        B.and_(B.eq_(B.u8(tx_dip, 0), 0xFF), B.le_(B.u8_low_nibble(B.u8(tx_dip, 1)), 2)),
    )
    gua_pref_ok = B.and_(B.eq_(dad_v, 2), B.eq_(gua_st_v, 2), B.ne_(gua_v, zeros16))
    gua2_pref_ok = B.and_(B.eq_(dad_v, 2), B.eq_(gua2_st_v, 2), B.ne_(gua2_v, zeros16))
    gua_any_ok = B.and_(B.eq_(dad_v, 2), B.ge_(gua_st_v, 2), B.le_(gua_st_v, 3), B.ne_(gua_v, zeros16))
    gua2_any_ok = B.and_(B.eq_(dad_v, 2), B.ge_(gua2_st_v, 2), B.le_(gua2_st_v, 3), B.ne_(gua2_v, zeros16))
    global_src = B.ite_(gua_pref_ok, gua_v, B.ite_(gua2_pref_ok, gua2_v, B.ite_(gua_any_ok, gua_v, B.ite_(gua2_any_ok, gua2_v, ll_v))))
    auto_src = B.ite_(is_dst_ll_or_mc, B.ite_(B.ne_(ll_v, zeros16), ll_v, global_src), global_src)
    eff_tx_src = B.ite_(B.and_(B.eq_(B.b_len(tx_sip), 16), B.ne_(tx_sip, zeros16)), B.b_slice(tx_sip, 0, 16), auto_src)
    tx_nh = compute_nh6(tx_dip)
    eff_mtu6 = B.ite_(
        B.eq_(tx_dip, B.var("pmtu0_dst")), B.var("pmtu0_val"),
        B.ite_(B.eq_(tx_dip, B.var("pmtu1_dst")), B.var("pmtu1_val"),
        B.ite_(B.eq_(tx_dip, B.var("pmtu2_dst")), B.var("pmtu2_val"),
        B.ite_(B.eq_(tx_dip, B.var("pmtu3_dst")), B.var("pmtu3_val"), B.var("mtu6")))),
    )
    max_frag6 = B.ite_(
        B.eq_(tx_dip, B.var("pmtu0_dst")), B.var("pmtu0_mf"),
        B.ite_(B.eq_(tx_dip, B.var("pmtu1_dst")), B.var("pmtu1_mf"),
        B.ite_(B.eq_(tx_dip, B.var("pmtu2_dst")), B.var("pmtu2_mf"),
        B.ite_(B.eq_(tx_dip, B.var("pmtu3_dst")), B.var("pmtu3_mf"), B.var("mtu6_mf")))),
    )
    tx_base_ok = B.and_(
        B.eq_(B.b_len(tx_dip), 16),
        B.or_(B.eq_(B.b_len(tx_sip), 0), B.eq_(B.b_len(tx_sip), 16)),
        B.eq_(dad_v, 2),
        B.ne_(eff_tx_src, zeros16),
        B.ne_(tx_nh, zeros16),
        B.le_(tx_plen, 4400),
    )

    def _frag6_pkt(src, dst, nh_v, fid, foff_bytes, m_bit, chunk):
        fh = B.b_concat(B.pack8(nh_v), B.bytes_lit([0]), B.pack16be(B.add_(foff_bytes, 1 if m_bit else 0)), B.pack32be(fid))
        return _ipv6_build_pkt(B, src, dst, B.var("tx_hlim"), 44, B.b_concat(fh, chunk))

    next_fid6 = B.ite_(B.ge_(B.var("frag_id6"), 0x7FFFFFFE), 1, B.add_(B.var("frag_id6"), 1))
    next_d6xid = B.ite_(B.ge_(B.var("dhcp6_xid"), 0xFFFFFF), 1, B.add_(B.var("dhcp6_xid"), 1))

    # Reassembled IPv6 packet RX
    r6_sip = B.ev("src_ip")
    r6_dip = B.ev("dst_ip")
    r6_nh = B.ev("next_hdr")
    r6_pay = B.ev("payload")
    r6_ohdr = B.ev("orig_hdr")
    r6_plen = B.b_len(r6_pay)
    r6_orig_pre = B.b_concat(r6_ohdr, B.b_slice(r6_pay, 0, B.min_(56, r6_plen)))
    r6_base = B.and_(B.eq_(B.b_len(r6_sip), 16), B.eq_(B.b_len(r6_dip), 16), B.le_(B.b_len(r6_ohdr), 40))
    r6_udp = B.and_(r6_base, B.eq_(r6_nh, 17), _udp_valid(B, r6_sip, r6_dip, r6_pay, require_csum=True))
    r6_tcp = B.and_(r6_base, B.eq_(r6_nh, 6), _tcp_valid(B, r6_sip, r6_dip, r6_pay))
    r6_echo = B.and_(
        r6_base, B.eq_(r6_nh, 58), B.ge_(r6_plen, 8),
        B.eq_(B.u8(r6_pay, 0), 128), B.eq_(B.u8(r6_pay, 1), 0),
        B.eq_(_csum_pseudo(B, r6_sip, r6_dip, 58, r6_pay), 0),
        have_unicast_src, B.le_(B.add_(40, r6_plen), B.var("mtu6")),
    )
    r6_echo_src = B.ite_(B.eq_(r6_dip, gua_v), gua_v, B.ite_(B.eq_(r6_dip, gua2_v), gua2_v, B.ite_(B.ne_(ll_v, zeros16), ll_v, gua_v)))

    # init_if6 helper expressions
    i6_ip = B.ev("ip6")
    i6_plen = B.ev("plen")
    i6_gw = B.ev("gw6")
    i6_mac = B.ev("mac")
    i6_mtu = B.ev("mtu")
    i6_valid = B.and_(
        B.eq_(B.b_len(i6_ip), 16), B.eq_(B.b_len(i6_gw), 16), B.eq_(B.b_len(i6_mac), 6),
        B.ge_(i6_mtu, 1280), B.le_(i6_mtu, 1500),
        B.ge_(i6_plen, 0), B.le_(i6_plen, 128),
        B.or_(B.eq_(i6_plen, 0), B.eq_(i6_plen, 64), B.eq_(i6_plen, 128)),
    )
    i6_eui = _eui64_ll(B, i6_mac)
    i6_is_ll = B.and_(B.eq_(B.u8(i6_ip, 0), 0xFE), B.eq_(B.u8(i6_ip, 1), 0x80))
    i6_has_gua = B.and_(B.ne_(i6_ip, zeros16), B.not_(i6_is_ll))

    echo_src = B.ite_(dst_is_gua, gua_v, B.ite_(dst_is_gua2, gua2_v, B.ite_(B.ne_(ll_v, zeros16), ll_v, gua_v)))
    echo_reply = _eth_unicast6_frame(
        B, B.b_slice(f, 6, 6), B.var("local_mac"),
        _ipv6_build_pkt(B, echo_src, sip, 64, 58,
                        _icmpv6_build_pkt(B, echo_src, sip, 129, 0, B.b_slice(f, 58, B.sub_(plen, 4)))),
        vlan_tci=vlan_tci6,
    )
    ex_echo_src = echo_src
    ex_echo_reply = _eth_unicast6_frame(
        B, B.b_slice(f, 6, 6), B.var("local_mac"),
        _ipv6_build_pkt(B, ex_echo_src, sip, 64, 58,
                        _icmpv6_build_pkt(B, ex_echo_src, sip, 129, 0, B.b_slice(f, B.add_(ex_off, 4), B.sub_(ex_rem, 4)))),
        vlan_tci=vlan_tci6,
    )
    ns_sllao_ok = B.and_(B.ge_(plen, 32), B.eq_(B.u8(f, 78), 1), B.eq_(B.u8(f, 79), 1))
    ns_peer_mac = B.ite_(ns_sllao_ok, B.b_slice(f, 80, 6), B.b_slice(f, 6, 6))
    na_tllao = B.ite_(B.and_(B.ge_(plen, 32), B.eq_(B.u8(f, 78), 2), B.eq_(B.u8(f, 79), 1)), B.b_slice(f, 80, 6), B.bytes_lit([]))
    new_gua_expr = B.b_concat(B.b_slice(B.var("_ra_pio"), 0, 8), B.b_slice(ll_v, 8, 8))

    # L4 / Reassembly error TX guards
    u6_peer = B.ev("src_ip")
    u6_our = B.ev("dst_ip")
    u6_pre = B.ev("orig_prefix")
    u6_ok = B.and_(B.eq_(B.b_len(u6_peer), 16), B.eq_(B.b_len(u6_our), 16),
                   B.eq_(dad_v, 2), B.ne_(B.u8(u6_our, 0), 255), B.ne_(compute_nh6(u6_peer), zeros16))
    u6_body = B.b_concat(B.bytes_lit([0, 0, 0, 0]), B.b_slice(u6_pre, 0, B.min_(B.b_len(u6_pre), 96)))
    u6_pkt = _ipv6_build_pkt(B, u6_our, u6_peer, 64, 58, _icmpv6_build_pkt(B, u6_our, u6_peer, 1, 4, u6_body))
    tmo6_pkt = _ipv6_build_pkt(B, u6_our, u6_peer, 64, 58, _icmpv6_build_pkt(B, u6_our, u6_peer, 3, 1, u6_body))

    t6_peer = B.ev("src_ip")
    t6_our = B.ev("dst_ip")
    t6_ok = B.and_(B.eq_(B.b_len(t6_peer), 16), B.eq_(B.b_len(t6_our), 16),
                   B.eq_(dad_v, 2), B.ne_(B.u8(t6_our, 0), 255), B.ne_(compute_nh6(t6_peer), zeros16))
    t6_rst_seq = B.ite_(B.ev("is_ack"), B.ev("ack"), B.seq_lit(0))
    t6_rst_ack = B.ite_(B.ev("is_ack"), B.seq_lit(0), B.seq_add_(B.ev("seq"), B.max_(1, B.ev("seg_len"))))
    t6_rst_fl = B.ite_(B.ev("is_ack"), 4, 20)
    t6_seg = _tcp_build_seg(B, t6_our, t6_peer, B.ev("dst_port"), B.ev("src_port"),
                            t6_rst_seq, t6_rst_ack, t6_rst_fl, 0, 0, B.bytes_lit([]))
    t6_pkt = _ipv6_build_pkt(B, t6_our, t6_peer, 64, 6, t6_seg)

    mld_sip = B.ite_(B.and_(B.eq_(B.b_len(B.ev("src_ip")), 16), B.ne_(B.ev("src_ip"), zeros16)), B.b_slice(B.ev("src_ip"), 0, 16), ll_v)
    mld_dip = B.b_slice(B.ev("dst_ip"), 0, 16)
    mld_tx_ok = B.and_(B.eq_(B.b_len(B.ev("dst_ip")), 16), B.ne_(mld_sip, zeros16), B.le_(B.b_len(B.ev("payload")), 256))
    mld_pkt = _ipv6_build_pkt(B, mld_sip, mld_dip, 1, 0, B.b_concat(_hbh_router_alert_mld(B), B.ev("payload")))

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "ipv6-icmpv6",
        "scope": {"terminal_states": [], "excluded": ["Full IPsec AH/ESP payload transform"]},
        "states": ["READY"],
        "initial_state": "READY",
        "requirements": reqs,
        "variables": {
            "local_mac": {"type": "bytes", "initial": [0] * 6},
            "ll_ip": {"type": "bytes", "initial": [0] * 16},
            "gua_ip": {"type": "bytes", "initial": [0] * 16},
            "gua_prefix": {"type": "bytes", "initial": [0] * 16},
            "gua2_ip": {"type": "bytes", "initial": [0] * 16},
            "gua2_prefix": {"type": "bytes", "initial": [0] * 16},
            "gateway6": {"type": "bytes", "initial": [0] * 16},
            "dns_ip6": {"type": "bytes", "initial": [0] * 16},
            "mcast6_0": {"type": "bytes", "initial": [0] * 16},
            "mcast6_1": {"type": "bytes", "initial": [0] * 16},
            "rt0_net": {"type": "bytes", "initial": [0] * 16},
            "rt0_gw": {"type": "bytes", "initial": [0] * 16},
            "rt1_net": {"type": "bytes", "initial": [0] * 16},
            "rt1_gw": {"type": "bytes", "initial": [0] * 16},
            "pmtu0_dst": {"type": "bytes", "initial": [0] * 16},
            "pmtu1_dst": {"type": "bytes", "initial": [0] * 16},
            "pmtu2_dst": {"type": "bytes", "initial": [0] * 16},
            "pmtu3_dst": {"type": "bytes", "initial": [0] * 16},
            "_dad_tgt": {"type": "bytes", "initial": [0] * 16},
            "_ra_sllao": {"type": "bytes", "initial": []},
            "_ra_pio": {"type": "bytes", "initial": [0] * 16},
            "_ra_rdnss": {"type": "bytes", "initial": [0] * 16},
            "_nh_dst": {"type": "bytes", "initial": [0] * 16},
            "_tx_src": {"type": "bytes", "initial": [0] * 16},
            "mtu6": {"type": "int", "initial": 1500},
            "mtu6_mf": {"type": "int", "initial": 1448},
            "pmtu0_val": {"type": "int", "initial": 1500},
            "pmtu1_val": {"type": "int", "initial": 1500},
            "pmtu2_val": {"type": "int", "initial": 1500},
            "pmtu3_val": {"type": "int", "initial": 1500},
            "pmtu0_mf": {"type": "int", "initial": 1448},
            "pmtu1_mf": {"type": "int", "initial": 1448},
            "pmtu2_mf": {"type": "int", "initial": 1448},
            "pmtu3_mf": {"type": "int", "initial": 1448},
            "_tx_mf": {"type": "int", "initial": 1448},
            "pmtu_rr": {"type": "int", "initial": 0},
            "dad_state": {"type": "int", "initial": 0},
            "gua_plen": {"type": "int", "initial": 0},
            "gua2_plen": {"type": "int", "initial": 0},
            "gua_state": {"type": "int", "initial": 0},
            "gua2_state": {"type": "int", "initial": 0},
            "gua_pref_s": {"type": "int", "initial": 0},
            "gua_valid_s": {"type": "int", "initial": 0},
            "gua2_pref_s": {"type": "int", "initial": 0},
            "gua2_valid_s": {"type": "int", "initial": 0},
            "rs_retries": {"type": "int", "initial": 0},
            "frag_id6": {"type": "int", "initial": 1},
            "dhcp6_xid": {"type": "int", "initial": 1},
            "rt0_plen": {"type": "int", "initial": 0},
            "rt1_plen": {"type": "int", "initial": 0},
            "mc0_active": {"type": "bool", "initial": False},
            "mc1_active": {"type": "bool", "initial": False},
            "_ra_off": {"type": "int", "initial": 0},
            "_ra_end": {"type": "int", "initial": 0},
            "_ra_k": {"type": "int", "initial": 0},
            "_ra_l": {"type": "int", "initial": 0},
            "_ra_pref_s": {"type": "int", "initial": 0},
            "_ra_valid_s": {"type": "int", "initial": 0},
            "_eh_off": {"type": "int", "initial": 0},
            "_eh_nh": {"type": "int", "initial": 0},
            "_eh_end": {"type": "int", "initial": 0},
            "_eh_err": {"type": "int", "initial": 0},
            "_eh_ptr": {"type": "int", "initial": 0},
            "_eh_ooff": {"type": "int", "initial": 0},
            "_eh_oend": {"type": "int", "initial": 0},
            "_eh_t": {"type": "int", "initial": 0},
            "_eh_l": {"type": "int", "initial": 0},
            "_to_base": {"type": "int", "initial": 0},
            "_to_off": {"type": "int", "initial": 0},
            "_to_end": {"type": "int", "initial": 0},
            "_to_fl": {"type": "int", "initial": 0},
            "_to_tot": {"type": "int", "initial": 0},
            "_to_mss": {"type": "int", "initial": 0},
            "_to_ws": {"type": "int", "initial": -1},
            "_to_sack_ok": {"type": "int", "initial": 0},
            "_to_has_sack": {"type": "int", "initial": 0},
            "_to_sack_cnt": {"type": "int", "initial": 0},
            "_to_sack_l": {"type": "seq32", "initial": 0},
            "_to_sack_r": {"type": "seq32", "initial": 0},
            "_to_sack2_l": {"type": "seq32", "initial": 0},
            "_to_sack2_r": {"type": "seq32", "initial": 0},
            "_to_sack3_l": {"type": "seq32", "initial": 0},
            "_to_sack3_r": {"type": "seq32", "initial": 0},
            "_to_has_ts": {"type": "int", "initial": 0},
            "_to_tsval": {"type": "int", "initial": 0},
            "_to_tsecr": {"type": "int", "initial": 0},
            "_to_k": {"type": "int", "initial": 0},
            "_to_l": {"type": "int", "initial": 0},
            "vlan_id": {"type": "int", "initial": 0},
            "vlan_pcp": {"type": "int", "initial": 0},
            "raw_enabled": {"type": "int", "initial": 0},
            "tx_hlim": {"type": "int", "initial": 64},
        },
        "events": {
            "cfg.init_if6": {"origin": "application", "fields": {"ip6": "bytes", "plen": "int", "gw6": "bytes", "mac": "bytes", "mtu": "int"}},
            "cfg.slaac_start": {"origin": "application", "fields": {"mac": "bytes"}},
            "cfg.add_route6": {"origin": "application", "fields": {"net": "bytes", "plen": "int", "gw": "bytes"}},
            "cfg.mcast6_set": {"origin": "application", "fields": {"slot": "int", "active": "int", "group_ip": "bytes"}},
            "cfg.set_dns6": {"origin": "application", "fields": {"dns_ip": "bytes"}},
            "cfg.set_vlan": {"origin": "application", "fields": {"vlan_id": "int", "pcp": "int"}},
            "cfg.set_raw": {"origin": "application", "fields": {"enabled": "int"}},
            "cfg.set_hlim": {"origin": "application", "fields": {"hlim": "int"}},
            "cfg.set_ttl": {"origin": "application", "fields": {"ttl": "int"}},
            "cfg.dhcp6_lease": {"origin": "application", "fields": {"gua_ip": "bytes", "dns_ip": "bytes", "pref_lt": "int", "valid_lt": "int", "stateful": "int"}},
            "cfg.dhcp6_release": {"origin": "application", "fields": {}},
            "net.rx_v6": {"origin": "network", "fields": {"frame": "bytes"}},
            "l3.rx_ext_done": {"origin": "network", "fields": {"frame": "bytes", "l4_off": "int", "eff_nh": "int", "err_kind": "int", "err_ptr": "int"}},
            "l3.rx_ra_done": {"origin": "network", "fields": {"m_flag": "bool", "o_flag": "bool"}},
            "l3.reassembled6": {"origin": "network", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "next_hdr": "int", "payload": "bytes", "orig_hdr": "bytes"}},
            "l3.tx_ip6": {"origin": "application", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes"}},
            "l3.tx_mldv2": {"origin": "application", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "payload": "bytes"}},
            "l3.send_icmp6_unreach": {"origin": "application", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "orig_prefix": "bytes"}},
            "l3.send_icmp6_tmo": {"origin": "application", "fields": {"src_ip": "bytes", "dst_ip": "bytes", "orig_prefix": "bytes"}},
            "l3.send_tcp6_rst": {"origin": "application", "fields": {
                "src_ip": "bytes", "dst_ip": "bytes", "src_port": "int", "dst_port": "int",
                "seq": "seq32", "ack": "seq32", "is_ack": "bool", "seg_len": "int",
            }},
            "tmr.dad": {"origin": "timer", "fields": {}},
            "tmr.rs": {"origin": "timer", "fields": {}},
            "tmr.gua_pref": {"origin": "timer", "fields": {}},
            "tmr.gua_valid": {"origin": "timer", "fields": {}},
            "tmr.gua2_pref": {"origin": "timer", "fields": {}},
            "tmr.gua2_valid": {"origin": "timer", "fields": {}},
            "tmr.pmtu6_age": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "wire_tx": {"fields": {"frame": "bytes"}},
            "ext_parsed": {"fields": {"frame": "bytes", "l4_off": "int", "eff_nh": "int", "err_kind": "int", "err_ptr": "int"}},
            "ra_parsed": {"fields": {"m_flag": "bool", "o_flag": "bool"}},
            "mld_query_rx": {"fields": {"is_general": "bool", "max_resp_ms": "int", "group_ip": "bytes"}},
            "ra_dhcp6_trigger": {"fields": {"mac": "bytes", "ll_ip": "bytes", "mode": "int", "xid": "int"}},
            "ndp_learn": {"fields": {"ip": "bytes", "mac": "bytes", "solicited": "bool"}},
            "ndp_resolve_tx": {"fields": {"ip": "bytes", "src_mac": "bytes", "src_ip": "bytes", "pkt": "bytes", "vlan_tci": "int"}},
            "frag6_in": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "frag_id": "int", "next_hdr": "int", "frag_off": "int", "mf": "bool", "hdr": "bytes", "payload": "bytes"}},
            "slaac_bound": {"fields": {"ll_ip": "bytes", "gua_ip": "bytes", "gateway6": "bytes"}},
            "udp_rx": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "src_port": "int", "dst_port": "int", "data": "bytes", "orig_prefix": "bytes"}},
            "raw6_rx": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "data": "bytes"}},
            "tcp_rx": {"fields": {
                "src_ip": "bytes", "dst_ip": "bytes", "src_port": "int", "dst_port": "int",
                "seq": "seq32", "ack": "seq32",
                "is_fin": "bool", "is_syn": "bool", "is_rst": "bool", "is_psh": "bool", "is_ack": "bool",
                "wnd": "int", "mss": "int", "ws": "int", "sack_ok": "bool",
                "has_sack": "bool", "sack_cnt": "int",
                "sack_l": "seq32", "sack_r": "seq32",
                "sack2_l": "seq32", "sack2_r": "seq32",
                "sack3_l": "seq32", "sack3_r": "seq32",
                "has_ts": "bool", "ts_val": "int", "ts_ecr": "int", "data": "bytes",
            }},
        },
        "timers": {
            "dad_tmr": {"event": "tmr.dad"},
            "rs_tmr": {"event": "tmr.rs"},
            "gua_pref_tmr": {"event": "tmr.gua_pref"},
            "gua_valid_tmr": {"event": "tmr.gua_valid"},
            "gua2_pref_tmr": {"event": "tmr.gua2_pref"},
            "gua2_valid_tmr": {"event": "tmr.gua2_valid"},
            "pmtu6_age_tmr": {"event": "tmr.pmtu6_age"},
        },
        "transitions": [
            # Configuration & SLAAC
            B.rule("IPV6.INIT_IF6", "READY", "READY", "cfg.init_if6", i6_valid,
                   [B.act_cancel("dad_tmr"), B.act_cancel("rs_tmr"),
                    B.act_cancel("gua_pref_tmr"), B.act_cancel("gua_valid_tmr"),
                    B.act_cancel("gua2_pref_tmr"), B.act_cancel("gua2_valid_tmr"),
                    B.act_cancel("pmtu6_age_tmr"),
                    B.act_set("local_mac", B.b_slice(i6_mac, 0, 6)),
                    B.act_set("ll_ip", B.ite_(i6_is_ll, B.b_slice(i6_ip, 0, 16), i6_eui)),
                    B.act_set("gua_ip", B.ite_(i6_has_gua, B.b_slice(i6_ip, 0, 16), zeros16)),
                    B.act_set("gua_prefix", B.ite_(i6_has_gua, B.b_concat(B.b_slice(i6_ip, 0, 8), zeros8), zeros16)),
                    B.act_set("gua_plen", B.ite_(i6_has_gua, B.ite_(B.eq_(i6_plen, 0), 64, i6_plen), 0)),
                    B.act_set("gua_state", B.ite_(i6_has_gua, 2, 0)),
                    B.act_set("gua2_ip", zeros16), B.act_set("gua2_prefix", zeros16),
                    B.act_set("gua2_plen", 0), B.act_set("gua2_state", 0),
                    B.act_set("gateway6", B.b_slice(i6_gw, 0, 16)),
                    B.act_set("mtu6", i6_mtu),
                    B.act_set("mtu6_mf", B.u16_align8_floor(B.sub_(i6_mtu, 48))),
                    *[B.act_set(f"pmtu{k}_dst", zeros16) for k in range(4)],
                    *[B.act_set(f"pmtu{k}_val", i6_mtu) for k in range(4)],
                    *[B.act_set(f"pmtu{k}_mf", B.var("mtu6_mf")) for k in range(4)],
                    B.act_set("dad_state", 2),
                    B.act_set("rs_retries", 0)],
                   ["L3.IP6"]),
            B.rule("IPV6.INIT_IF6_DROP", "READY", "READY", "cfg.init_if6", B.not_(i6_valid), [], ["L3.IP6"]),
            B.rule("IPV6.SLAAC_START", "READY", "READY", "cfg.slaac_start", B.eq_(B.b_len(B.ev("mac")), 6),
                   [B.act_cancel("rs_tmr"),
                    B.act_cancel("gua_pref_tmr"), B.act_cancel("gua_valid_tmr"),
                    B.act_cancel("gua2_pref_tmr"), B.act_cancel("gua2_valid_tmr"),
                    B.act_set("local_mac", B.b_slice(B.ev("mac"), 0, 6)),
                    B.act_set("ll_ip", _eui64_ll(B, B.ev("mac"))),
                    B.act_set("gua_ip", zeros16), B.act_set("gua_prefix", zeros16),
                    B.act_set("gua_plen", 0), B.act_set("gua_state", 0),
                    B.act_set("gua2_ip", zeros16), B.act_set("gua2_prefix", zeros16),
                    B.act_set("gua2_plen", 0), B.act_set("gua2_state", 0),
                    B.act_set("gateway6", zeros16),
                    B.act_set("mtu6", 1500),
                    B.act_set("mtu6_mf", 1448),
                    B.act_set("dad_state", 1),
                    B.act_set("_dad_tgt", B.var("ll_ip")),
                    B.act_set("rs_retries", 0),
                    B.act_emit("wire_tx", frame=_ndp_ns_frame(B, zeros16, B.var("local_mac"), B.var("ll_ip"), include_sllao=False, vlan_tci=vlan_tci6)),
                    B.act_arm("dad_tmr", 200)],
                   ["L3.SLAAC"]),
            B.rule("IPV6.SLAAC_START_DROP", "READY", "READY", "cfg.slaac_start", B.ne_(B.b_len(B.ev("mac")), 6), [], ["L3.SLAAC"]),
            B.rule("IPV6.ADD_ROUTE6_0", "READY", "READY", "cfg.add_route6",
                   B.and_(B.eq_(B.b_len(B.ev("net")), 16), B.eq_(B.b_len(B.ev("gw")), 16),
                          B.ge_(B.ev("plen"), 0), B.le_(B.ev("plen"), 128),
                          B.or_(B.eq_(B.ev("plen"), 64), B.eq_(B.ev("plen"), 128)),
                          B.eq_(B.var("rt0_plen"), 0)),
                   [B.act_set("rt0_net", B.b_slice(B.ev("net"), 0, 16)),
                    B.act_set("rt0_gw", B.b_slice(B.ev("gw"), 0, 16)),
                    B.act_set("rt0_plen", B.ev("plen"))],
                   ["L3.IP6"]),
            B.rule("IPV6.ADD_ROUTE6_1", "READY", "READY", "cfg.add_route6",
                   B.and_(B.eq_(B.b_len(B.ev("net")), 16), B.eq_(B.b_len(B.ev("gw")), 16),
                          B.ge_(B.ev("plen"), 0), B.le_(B.ev("plen"), 128),
                          B.or_(B.eq_(B.ev("plen"), 64), B.eq_(B.ev("plen"), 128)),
                          B.ne_(B.var("rt0_plen"), 0)),
                   [B.act_set("rt1_net", B.b_slice(B.ev("net"), 0, 16)),
                    B.act_set("rt1_gw", B.b_slice(B.ev("gw"), 0, 16)),
                    B.act_set("rt1_plen", B.ev("plen"))],
                   ["L3.IP6"]),
            B.rule("IPV6.ADD_ROUTE6_DROP", "READY", "READY", "cfg.add_route6",
                   B.not_(B.and_(B.eq_(B.b_len(B.ev("net")), 16), B.eq_(B.b_len(B.ev("gw")), 16),
                                 B.ge_(B.ev("plen"), 0), B.le_(B.ev("plen"), 128),
                                 B.or_(B.eq_(B.ev("plen"), 64), B.eq_(B.ev("plen"), 128)))),
                   [], ["L3.IP6"]),
            B.rule("IPV6.MCAST6_0", "READY", "READY", "cfg.mcast6_set",
                   B.and_(B.eq_(B.ev("slot"), 0), B.eq_(B.b_len(B.ev("group_ip")), 16)),
                   [B.act_set("mc0_active", B.ne_(B.ev("active"), 0)),
                    B.act_set("mcast6_0", B.b_slice(B.ev("group_ip"), 0, 16))],
                   ["L3.IP6"]),
            B.rule("IPV6.MCAST6_1", "READY", "READY", "cfg.mcast6_set",
                   B.and_(B.eq_(B.ev("slot"), 1), B.eq_(B.b_len(B.ev("group_ip")), 16)),
                   [B.act_set("mc1_active", B.ne_(B.ev("active"), 0)),
                    B.act_set("mcast6_1", B.b_slice(B.ev("group_ip"), 0, 16))],
                   ["L3.IP6"]),
            B.rule("IPV6.MCAST6_DROP", "READY", "READY", "cfg.mcast6_set",
                   B.not_(B.and_(B.or_(B.eq_(B.ev("slot"), 0), B.eq_(B.ev("slot"), 1)), B.eq_(B.b_len(B.ev("group_ip")), 16))),
                   [], ["L3.IP6"]),
            B.rule("IPV6.SET_DNS6", "READY", "READY", "cfg.set_dns6", B.eq_(B.b_len(B.ev("dns_ip")), 16),
                   [B.act_set("dns_ip6", B.b_slice(B.ev("dns_ip"), 0, 16))], ["L3.IP6"]),
            B.rule("IPV6.SET_DNS6_DROP", "READY", "READY", "cfg.set_dns6", B.ne_(B.b_len(B.ev("dns_ip")), 16), [], ["L3.IP6"]),
            B.rule("IPV6.SET_VLAN_OK", "READY", "READY", "cfg.set_vlan",
                   B.and_(B.ge_(B.ev("vlan_id"), 0), B.le_(B.ev("vlan_id"), 4094),
                          B.ge_(B.ev("pcp"), 0), B.le_(B.ev("pcp"), 7)),
                   [B.act_set("vlan_id", B.ev("vlan_id")), B.act_set("vlan_pcp", B.ev("pcp"))],
                   ["L2.VLAN"]),
            B.rule("IPV6.SET_VLAN_NOP", "READY", "READY", "cfg.set_vlan",
                   B.not_(B.and_(B.ge_(B.ev("vlan_id"), 0), B.le_(B.ev("vlan_id"), 4094),
                                 B.ge_(B.ev("pcp"), 0), B.le_(B.ev("pcp"), 7))),
                   [], ["L2.VLAN"]),
            B.rule("IPV6.SET_RAW", "READY", "READY", "cfg.set_raw", True,
                   [B.act_set("raw_enabled", B.ite_(B.ne_(B.ev("enabled"), 0), 1, 0))],
                   ["L3.RAW"]),
            B.rule("IPV6.SET_HLIM_OK", "READY", "READY", "cfg.set_hlim",
                   B.and_(B.ge_(B.ev("hlim"), 1), B.le_(B.ev("hlim"), 255)),
                   [B.act_set("tx_hlim", B.ev("hlim"))],
                   ["L3.IP6"]),
            B.rule("IPV6.SET_HLIM_NOP", "READY", "READY", "cfg.set_hlim",
                   B.not_(B.and_(B.ge_(B.ev("hlim"), 1), B.le_(B.ev("hlim"), 255))),
                   [], ["L3.IP6"]),

            # DHCPv6 Lease sync
            B.rule("IPV6.DHCP6_LEASE_STATEFUL", "READY", "READY", "cfg.dhcp6_lease",
                   B.and_(B.eq_(B.b_len(B.ev("gua_ip")), 16), B.eq_(B.b_len(B.ev("dns_ip")), 16),
                          B.ne_(B.ev("stateful"), 0), B.ne_(B.ev("gua_ip"), zeros16)),
                   [B.act_set("gua_ip", B.b_slice(B.ev("gua_ip"), 0, 16)),
                    B.act_set("gua_prefix", B.b_concat(B.b_slice(B.ev("gua_ip"), 0, 8), zeros8)),
                    B.act_set("gua_plen", 128),
                    B.act_set("gua_state", 2),
                    B.act_set("dad_state", 2),
                    B.act_set("dns_ip6", B.ite_(B.ne_(B.ev("dns_ip"), zeros16), B.b_slice(B.ev("dns_ip"), 0, 16), B.var("dns_ip6"))),
                    B.act_emit("slaac_bound", ll_ip=ll_v, gua_ip=B.var("gua_ip"), gateway6=B.var("gateway6"))],
                   ["L3.SLAAC"]),
            B.rule("IPV6.DHCP6_LEASE_STATELESS", "READY", "READY", "cfg.dhcp6_lease",
                   B.and_(B.eq_(B.b_len(B.ev("gua_ip")), 16), B.eq_(B.b_len(B.ev("dns_ip")), 16),
                          B.or_(B.eq_(B.ev("stateful"), 0), B.eq_(B.ev("gua_ip"), zeros16))),
                   [B.act_set("dns_ip6", B.ite_(B.ne_(B.ev("dns_ip"), zeros16), B.b_slice(B.ev("dns_ip"), 0, 16), B.var("dns_ip6")))],
                   ["L3.SLAAC"]),
            B.rule("IPV6.DHCP6_LEASE_DROP", "READY", "READY", "cfg.dhcp6_lease",
                   B.not_(B.and_(B.eq_(B.b_len(B.ev("gua_ip")), 16), B.eq_(B.b_len(B.ev("dns_ip")), 16))),
                   [], ["L3.SLAAC"]),
            B.rule("IPV6.DHCP6_RELEASE", "READY", "READY", "cfg.dhcp6_release", True,
                   [B.act_cancel("gua_pref_tmr"), B.act_cancel("gua_valid_tmr"),
                    B.act_set("gua_ip", zeros16), B.act_set("gua_prefix", zeros16),
                    B.act_set("gua_plen", 0), B.act_set("gua_state", 0)],
                   ["L3.SLAAC"]),

            # Timers: DAD, RS, Address Lifetimes, PMTU Aging
            B.rule("IPV6.TMR_DAD_DONE", "READY", "READY", "tmr.dad",
                   B.eq_(dad_v, 1),
                   [B.act_set("dad_state", 2),
                    B.act_set("gua_state", B.ite_(B.ne_(B.var("gua_plen"), 0), 2, gua_st_v)),
                    B.act_set("rs_retries", 0),
                    B.act_emit("slaac_bound", ll_ip=ll_v, gua_ip=gua_v, gateway6=B.var("gateway6")),
                    B.act_arm("rs_tmr", 10)],
                   ["L3.SLAAC"]),
            B.rule("IPV6.TMR_DAD_NOOP", "READY", "READY", "tmr.dad", B.not_(B.eq_(dad_v, 1)), [], ["L3.SLAAC"]),
            B.rule("IPV6.TMR_RS_SEND", "READY", "READY", "tmr.rs",
                   B.and_(B.eq_(dad_v, 2), B.eq_(B.var("gua_plen"), 0), B.lt_(B.var("rs_retries"), 3)),
                   [B.act_set("rs_retries", B.add_(B.var("rs_retries"), 1)),
                    B.act_emit("wire_tx", frame=_ndp_rs_frame(B, ll_v, B.var("local_mac"), vlan_tci=vlan_tci6)),
                    B.act_arm("rs_tmr", 1000)],
                   ["L3.SLAAC"]),
            B.rule("IPV6.TMR_RS_NOOP", "READY", "READY", "tmr.rs",
                   B.not_(B.and_(B.eq_(dad_v, 2), B.eq_(B.var("gua_plen"), 0), B.lt_(B.var("rs_retries"), 3))),
                   [], ["L3.SLAAC"]),
            B.rule("IPV6.TMR_GUA_PREF", "READY", "READY", "tmr.gua_pref", B.eq_(gua_st_v, 2),
                   [B.act_set("gua_state", 3)], ["L3.SLAAC"]),
            B.rule("IPV6.TMR_GUA_PREF_NOOP", "READY", "READY", "tmr.gua_pref", B.not_(B.eq_(gua_st_v, 2)), [], ["L3.SLAAC"]),
            B.rule("IPV6.TMR_GUA_VALID", "READY", "READY", "tmr.gua_valid", B.not_(B.eq_(B.var("gua_plen"), 0)),
                   [B.act_cancel("gua_pref_tmr"),
                    B.act_set("gua_ip", zeros16), B.act_set("gua_prefix", zeros16),
                    B.act_set("gua_plen", 0), B.act_set("gua_state", 0)],
                   ["L3.SLAAC"]),
            B.rule("IPV6.TMR_GUA_VALID_NOOP", "READY", "READY", "tmr.gua_valid", B.eq_(B.var("gua_plen"), 0), [], ["L3.SLAAC"]),
            B.rule("IPV6.TMR_GUA2_PREF", "READY", "READY", "tmr.gua2_pref", B.eq_(gua2_st_v, 2),
                   [B.act_set("gua2_state", 3)], ["L3.SLAAC"]),
            B.rule("IPV6.TMR_GUA2_PREF_NOOP", "READY", "READY", "tmr.gua2_pref", B.not_(B.eq_(gua2_st_v, 2)), [], ["L3.SLAAC"]),
            B.rule("IPV6.TMR_GUA2_VALID", "READY", "READY", "tmr.gua2_valid", B.not_(B.eq_(B.var("gua2_plen"), 0)),
                   [B.act_cancel("gua2_pref_tmr"),
                    B.act_set("gua2_ip", zeros16), B.act_set("gua2_prefix", zeros16),
                    B.act_set("gua2_plen", 0), B.act_set("gua2_state", 0)],
                   ["L3.SLAAC"]),
            B.rule("IPV6.TMR_GUA2_VALID_NOOP", "READY", "READY", "tmr.gua2_valid", B.eq_(B.var("gua2_plen"), 0), [], ["L3.SLAAC"]),
            B.rule("IPV6.TMR_PMTU6_AGE", "READY", "READY", "tmr.pmtu6_age", True,
                   [*[B.act_set(f"pmtu{k}_dst", zeros16) for k in range(4)],
                    *[B.act_set(f"pmtu{k}_val", B.var("mtu6")) for k in range(4)],
                    *[B.act_set(f"pmtu{k}_mf", B.var("mtu6_mf")) for k in range(4)]],
                   ["L3.ICMP6"]),

            # RX IPv6
            B.rule("IPV6.RX_EXTHDR", "READY", "READY", "net.rx_v6", g_exthdr,
                   [*scan_exthdr_acts,
                    B.act_emit("ext_parsed", frame=f, l4_off=B.var("_eh_off"),
                               eff_nh=B.var("_eh_nh"), err_kind=B.var("_eh_err"), err_ptr=B.var("_eh_ptr"))],
                   ["L3.IP6"]),
            B.rule("IPV6.RX_FRAG6", "READY", "READY", "net.rx_v6", g_frag,
                   [B.act_emit("frag6_in",
                               src_ip=sip, dst_ip=dst, frag_id=B.u32be_int(f, 58), next_hdr=B.u8(f, 54),
                               frag_off=B.u16_align8_floor(B.u16be(f, 56)),
                               mf=_u8_has_bit(B, B.u8(f, 57), 1),
                               hdr=B.b_slice(f, 14, 40),
                               payload=B.b_slice(f, 62, B.sub_(plen, 8)))],
                   ["L3.IP6"]),
            B.rule("IPV6.RX_UDP", "READY", "READY", "net.rx_v6",
                   B.and_(g_udp, B.ne_(B.var("raw_enabled"), 1)),
                   [B.act_emit("udp_rx",
                               src_ip=sip, dst_ip=dst,
                               src_port=B.u16be(f, 54), dst_port=B.u16be(f, 56),
                               data=B.b_slice(f, 62, B.sub_(_udp_ulen(B, l4), 8)),
                               orig_prefix=B.b_slice(f, 14, B.min_(96, B.add_(40, plen))))],
                   ["L3.IP6"]),
            B.rule("IPV6.RX_UDP_RAW", "READY", "READY", "net.rx_v6",
                   B.and_(g_udp, B.eq_(B.var("raw_enabled"), 1)),
                   [B.act_emit("raw6_rx", src_ip=sip, dst_ip=dst, proto=nh, data=l4),
                    B.act_emit("udp_rx",
                               src_ip=sip, dst_ip=dst,
                               src_port=B.u16be(f, 54), dst_port=B.u16be(f, 56),
                               data=B.b_slice(f, 62, B.sub_(_udp_ulen(B, l4), 8)),
                               orig_prefix=B.b_slice(f, 14, B.min_(96, B.add_(40, plen))))],
                   ["L3.IP6", "L3.RAW"]),
            B.rule("IPV6.RX_TCP", "READY", "READY", "net.rx_v6", g_tcp,
                   [*_scan_tcp_opts_buf(B, f, 54, B.add_(54, plen)),
                    _emit_tcp_rx_at(B, f, sip, dst)],
                   ["L3.IP6"]),
            B.rule("IPV6.RX_ICMP6_ECHO", "READY", "READY", "net.rx_v6",
                   B.and_(g_echo, B.ne_(B.var("raw_enabled"), 1)),
                   [B.act_emit("wire_tx", frame=echo_reply)],
                   ["L3.ICMP6"]),
            B.rule("IPV6.RX_ICMP6_ECHO_RAW", "READY", "READY", "net.rx_v6",
                   B.and_(g_echo, B.eq_(B.var("raw_enabled"), 1)),
                   [B.act_emit("raw6_rx", src_ip=sip, dst_ip=dst, proto=nh, data=l4),
                    B.act_emit("wire_tx", frame=echo_reply)],
                   ["L3.ICMP6", "L3.RAW"]),
            B.rule("IPV6.RX_ICMP6_PTB_DEST", "READY", "READY", "net.rx_v6", g_ptb_dest,
                   [B.act_set("_eh_t", pmtu_wslot),
                    B.act_set("_eh_l", B.u16_align8_floor(B.sub_(ptb_clamped, 48))),
                    *[B.act_set(f"pmtu{k}_val", B.ite_(B.eq_(B.var("_eh_t"), k),
                                                       B.min_(B.ite_(pmtu_hits[k], B.var(f"pmtu{k}_val"), B.var("mtu6")), ptb_clamped),
                                                       B.var(f"pmtu{k}_val"))) for k in range(4)],
                    *[B.act_set(f"pmtu{k}_mf", B.ite_(B.eq_(B.var("_eh_t"), k),
                                                      B.min_(B.ite_(pmtu_hits[k], B.var(f"pmtu{k}_mf"), B.var("mtu6_mf")), B.var("_eh_l")),
                                                      B.var(f"pmtu{k}_mf"))) for k in range(4)],
                    B.act_set("pmtu_rr", B.ite_(B.and_(B.not_(any_hit), B.not_(any_emp)),
                                                B.ite_(B.ge_(B.var("pmtu_rr"), 3), 0, B.add_(B.var("pmtu_rr"), 1)),
                                                B.var("pmtu_rr"))),
                    *[B.act_set(f"pmtu{k}_dst", B.ite_(B.eq_(B.var("_eh_t"), k), ptb_dst, B.var(f"pmtu{k}_dst"))) for k in range(4)],
                    B.act_arm("pmtu6_age_tmr", 60000)],
                   ["L3.ICMP6"]),
            B.rule("IPV6.RX_ICMP6_PTB_IF", "READY", "READY", "net.rx_v6", g_ptb_if,
                   [B.act_set("mtu6", B.min_(B.var("mtu6"), ptb_clamped)),
                    B.act_set("mtu6_mf", B.min_(B.var("mtu6_mf"), B.u16_align8_floor(B.sub_(ptb_clamped, 48)))),
                    B.act_arm("pmtu6_age_tmr", 60000)],
                   ["L3.ICMP6"]),
            B.rule("IPV6.RX_MLD_QUERY", "READY", "READY", "net.rx_v6", g_mld_query,
                   [B.act_emit("mld_query_rx",
                               is_general=B.eq_(B.b_slice(f, 62, 16), zeros16),
                               max_resp_ms=B.u16be(f, 58),
                               group_ip=B.b_slice(f, 62, 16))],
                   ["L3.ICMP6"]),
            B.rule("IPV6.RX_NS_DAD_CONFLICT", "READY", "READY", "net.rx_v6", g_ns_dad,
                   [B.act_cancel("dad_tmr"), B.act_cancel("rs_tmr"), B.act_set("dad_state", 3)],
                   ["L3.SLAAC"]),
            B.rule("IPV6.RX_NS_DEFEND", "READY", "READY", "net.rx_v6", g_ns_defend,
                   [B.act_emit("wire_tx", frame=_ndp_na_frame(B, ndp_tgt, B.var("local_mac"), all_nodes, None, ndp_tgt, 0x20, vlan_tci=vlan_tci6))],
                   ["L2.NDP"]),
            B.rule("IPV6.RX_NS_REPLY", "READY", "READY", "net.rx_v6", g_ns_reply,
                   [B.act_emit("ndp_learn", ip=sip, mac=ns_peer_mac, solicited=False),
                    B.act_emit("wire_tx", frame=_ndp_na_frame(B, ndp_tgt, B.var("local_mac"), sip, ns_peer_mac, ndp_tgt, 0x60, vlan_tci=vlan_tci6))],
                   ["L2.NDP"]),
            B.rule("IPV6.RX_NA_DAD_CONFLICT", "READY", "READY", "net.rx_v6", g_na_dad,
                   [B.act_cancel("dad_tmr"), B.act_cancel("rs_tmr"), B.act_set("dad_state", 3)],
                   ["L3.SLAAC"]),
            B.rule("IPV6.RX_NA_LEARN", "READY", "READY", "net.rx_v6", g_na_learn,
                   [B.act_emit("ndp_learn", ip=ndp_tgt, mac=na_tllao, solicited=_u8_has_bit(B, B.u8(f, 58), 64))],
                   ["L2.NDP"]),
            B.rule("IPV6.RX_REDIRECT", "READY", "READY", "net.rx_v6", g_redirect,
                   [B.act_set("rt0_net", B.ite_(redir_use_rt0, redir_dst, B.var("rt0_net"))),
                    B.act_set("rt0_gw", B.ite_(redir_use_rt0, redir_gw, B.var("rt0_gw"))),
                    B.act_set("rt0_plen", B.ite_(redir_use_rt0, 128, B.var("rt0_plen"))),
                    B.act_set("rt1_net", B.ite_(B.not_(redir_use_rt0), redir_dst, B.var("rt1_net"))),
                    B.act_set("rt1_gw", B.ite_(B.not_(redir_use_rt0), redir_gw, B.var("rt1_gw"))),
                    B.act_set("rt1_plen", B.ite_(B.not_(redir_use_rt0), 128, B.var("rt1_plen"))),
                    B.act_emit("ndp_learn", ip=redir_tgt, mac=redir_tllao, solicited=False)],
                   ["L2.NDP"]),
            B.rule("IPV6.RX_RA", "READY", "READY", "net.rx_v6", ra_base,
                   [*scan_ra_acts,
                    B.act_set("gateway6", B.ite_(B.ne_(sip, zeros16), sip, B.var("gateway6"))),
                    rdnss_update,
                    B.act_emit("ndp_learn", ip=sip, mac=B.var("_ra_sllao"), solicited=False),
                    B.act_emit("ra_parsed", m_flag=ra_m_flag, o_flag=ra_o_flag)],
                   ["L3.SLAAC"]),
            B.rule("IPV6.RX_RAW_OTHER", "READY", "READY", "net.rx_v6",
                   B.and_(base_ok, B.not_(g_rx_valid),
                          B.eq_(B.var("raw_enabled"), 1),
                          B.or_(B.ne_(nh, 58), B.and_(B.ge_(plen, 4), B.eq_(_csum_pseudo(B, sip, dst, 58, l4), 0)))),
                   [B.act_emit("raw6_rx", src_ip=sip, dst_ip=dst, proto=nh, data=l4)],
                   ["L3.RAW"]),
            B.rule("IPV6.RX_DROP_OTHER", "READY", "READY", "net.rx_v6",
                   B.and_(base_ok, B.not_(g_rx_valid),
                          B.not_(B.and_(B.eq_(B.var("raw_enabled"), 1),
                                        B.or_(B.ne_(nh, 58), B.and_(B.ge_(plen, 4), B.eq_(_csum_pseudo(B, sip, dst, 58, l4), 0)))))),
                   [], ["L3.IP6"]),
            B.rule("IPV6.RX_DROP_BAD", "READY", "READY", "net.rx_v6", B.not_(base_ok), [], ["L3.IP6"]),

            # Post RA-scan dispatch
            B.rule("IPV6.RA_PIO", "READY", "READY", "l3.rx_ra_done", ra_bind_cond,
                   [B.act_cancel("rs_tmr"),
                    B.act_set("gua_prefix", B.var("_ra_pio")),
                    B.act_set("gua_ip", new_gua_expr),
                    B.act_set("gua_plen", 64),
                    B.act_set("gua_state", 1),
                    B.act_set("gua_pref_s", B.var("_ra_pref_s")),
                    B.act_set("gua_valid_s", B.var("_ra_valid_s")),
                    B.act_arm("gua_pref_tmr", pref_ms_e),
                    B.act_arm("gua_valid_tmr", valid_ms_e),
                    B.act_set("dad_state", 1),
                    B.act_set("_dad_tgt", B.var("gua_ip")),
                    B.act_emit("wire_tx", frame=_ndp_ns_frame(B, zeros16, B.var("local_mac"), B.var("gua_ip"), include_sllao=False, vlan_tci=vlan_tci6)),
                    B.act_arm("dad_tmr", 200)],
                   ["L3.SLAAC"]),
            B.rule("IPV6.RA_PIO2", "READY", "READY", "l3.rx_ra_done", ra_bind2_cond,
                   [B.act_set("gua2_prefix", B.var("_ra_pio")),
                    B.act_set("gua2_ip", new_gua_expr),
                    B.act_set("gua2_plen", 64),
                    B.act_set("gua2_state", 2),
                    B.act_set("gua2_pref_s", B.var("_ra_pref_s")),
                    B.act_set("gua2_valid_s", B.var("_ra_valid_s")),
                    B.act_arm("gua2_pref_tmr", pref_ms_e),
                    B.act_arm("gua2_valid_tmr", valid_ms_e),
                    B.act_emit("slaac_bound", ll_ip=ll_v, gua_ip=gua_v, gateway6=B.var("gateway6"))],
                   ["L3.SLAAC"]),
            B.rule("IPV6.RA_DHCP6", "READY", "READY", "l3.rx_ra_done",
                   B.and_(B.not_(ra_bind_cond), B.not_(ra_bind2_cond), ra_dhcp_want),
                   [B.act_emit("ra_dhcp6_trigger", mac=B.var("local_mac"), ll_ip=ll_v,
                               mode=B.ite_(B.ev("m_flag"), 1, 0), xid=B.var("dhcp6_xid")),
                    B.act_set("dhcp6_xid", next_d6xid)],
                   ["L3.SLAAC"]),
            B.rule("IPV6.RA_OTHER", "READY", "READY", "l3.rx_ra_done",
                   B.and_(B.not_(ra_bind_cond), B.not_(ra_bind2_cond), B.not_(ra_dhcp_want)),
                   [], ["L3.SLAAC"]),

            # Post Extension-Header dispatch
            B.rule("IPV6.EXT_PARAM_PROB", "READY", "READY", "l3.rx_ext_done", ex_pp,
                   [B.act_emit("wire_tx", frame=pp_reply)],
                   ["L3.ICMP6"]),
            B.rule("IPV6.EXT_FRAG6", "READY", "READY", "l3.rx_ext_done", ex_frag,
                   [B.act_emit("frag6_in",
                               src_ip=sip, dst_ip=dst, frag_id=B.u32be_int(f, B.add_(ex_off, 4)),
                               next_hdr=B.u8(f, ex_off),
                               frag_off=B.u16_align8_floor(B.u16be(f, B.add_(ex_off, 2))),
                               mf=_u8_has_bit(B, B.u8(f, B.add_(ex_off, 3)), 1),
                               hdr=B.b_slice(f, 14, 40),
                               payload=B.b_slice(f, B.add_(ex_off, 8), B.sub_(ex_rem, 8)))],
                   ["L3.IP6"]),
            B.rule("IPV6.EXT_UDP", "READY", "READY", "l3.rx_ext_done", ex_udp,
                   [B.act_emit("udp_rx",
                               src_ip=sip, dst_ip=dst,
                               src_port=B.u16be(f, ex_off), dst_port=B.u16be(f, B.add_(ex_off, 2)),
                               data=B.b_slice(f, B.add_(ex_off, 8), B.sub_(_udp_ulen(B, ex_l4), 8)),
                               orig_prefix=B.b_slice(f, 14, B.min_(96, B.add_(40, plen))))],
                   ["L3.IP6"]),
            B.rule("IPV6.EXT_TCP", "READY", "READY", "l3.rx_ext_done", ex_tcp,
                   [*_scan_tcp_opts_buf(B, f, ex_off, ex_end),
                    _emit_tcp_rx_at(B, f, sip, dst)],
                   ["L3.IP6"]),
            B.rule("IPV6.EXT_ECHO", "READY", "READY", "l3.rx_ext_done", ex_echo,
                   [B.act_emit("wire_tx", frame=ex_echo_reply)],
                   ["L3.ICMP6"]),
            B.rule("IPV6.EXT_MLD_QUERY", "READY", "READY", "l3.rx_ext_done", ex_mld_q,
                   [B.act_emit("mld_query_rx",
                               is_general=B.eq_(B.b_slice(f, B.add_(ex_off, 8), 16), zeros16),
                               max_resp_ms=B.u16be(f, B.add_(ex_off, 4)),
                               group_ip=B.b_slice(f, B.add_(ex_off, 8), 16))],
                   ["L3.ICMP6"]),
            B.rule("IPV6.EXT_DROP", "READY", "READY", "l3.rx_ext_done", B.not_(ex_valid), [], ["L3.IP6"]),

            # Reassembled RX
            B.rule("IPV6.REASS_UDP", "READY", "READY", "l3.reassembled6", r6_udp,
                   [B.act_emit("udp_rx",
                               src_ip=r6_sip, dst_ip=r6_dip,
                               src_port=B.u16be(r6_pay, 0), dst_port=B.u16be(r6_pay, 2),
                               data=B.b_slice(r6_pay, 8, B.sub_(_udp_ulen(B, r6_pay), 8)),
                               orig_prefix=r6_orig_pre)],
                   ["L3.IP6"]),
            B.rule("IPV6.REASS_TCP", "READY", "READY", "l3.reassembled6", r6_tcp,
                   [*_scan_tcp_opts_buf(B, r6_pay, 0, r6_plen),
                    _emit_tcp_rx_at(B, r6_pay, r6_sip, r6_dip)],
                   ["L3.IP6"]),
            B.rule("IPV6.REASS_ECHO", "READY", "READY", "l3.reassembled6", r6_echo,
                   [B.act_set("_nh_dst", compute_nh6(r6_sip)),
                    B.act_emit("ndp_resolve_tx", ip=B.var("_nh_dst"), src_mac=B.var("local_mac"), src_ip=r6_echo_src,
                               pkt=_ipv6_build_pkt(B, r6_echo_src, r6_sip, 64, 58,
                                                   _icmpv6_build_pkt(B, r6_echo_src, r6_sip, 129, 0, B.b_slice(r6_pay, 4, B.sub_(r6_plen, 4)))),
                               vlan_tci=vlan_tci6)],
                   ["L3.ICMP6"]),
            B.rule("IPV6.REASS_DROP", "READY", "READY", "l3.reassembled6", B.not_(B.or_(r6_udp, r6_tcp, r6_echo)), [], ["L3.IP6"]),

            # TX IPv6 (multicast direct + unicast using per-dest PMTU6)
            B.rule("IPV6.TX_MCAST_SINGLE", "READY", "READY", "l3.tx_ip6",
                   B.and_(tx_base_ok, B.eq_(B.u8(tx_dip, 0), 255), B.le_(B.add_(40, tx_plen), eff_mtu6)),
                   [B.act_set("_tx_src", eff_tx_src),
                    B.act_emit("wire_tx", frame=_mcast6_eth_frame(
                        B, tx_dip, B.var("local_mac"),
                        _ipv6_build_pkt(B, B.var("_tx_src"), tx_dip, B.var("tx_hlim"), tx_proto, tx_pay),
                        vlan_tci=vlan_tci6))],
                   ["L3.IP6"]),
            B.rule("IPV6.TX_MCAST_DROP", "READY", "READY", "l3.tx_ip6",
                   B.and_(tx_base_ok, B.eq_(B.u8(tx_dip, 0), 255), B.not_(B.le_(B.add_(40, tx_plen), eff_mtu6))),
                   [], ["L3.IP6"]),
            B.rule("IPV6.TX_SINGLE", "READY", "READY", "l3.tx_ip6",
                   B.and_(tx_base_ok, B.ne_(B.u8(tx_dip, 0), 255), B.le_(B.add_(40, tx_plen), eff_mtu6)),
                   [B.act_set("_nh_dst", tx_nh),
                    B.act_set("_tx_src", eff_tx_src),
                    B.act_emit("ndp_resolve_tx", ip=B.var("_nh_dst"), src_mac=B.var("local_mac"), src_ip=B.var("_tx_src"),
                               pkt=_ipv6_build_pkt(B, B.var("_tx_src"), tx_dip, B.var("tx_hlim"), tx_proto, tx_pay),
                               vlan_tci=vlan_tci6)],
                   ["L3.IP6"]),
            B.rule("IPV6.TX_FRAG2", "READY", "READY", "l3.tx_ip6",
                   B.and_(tx_base_ok, B.ne_(B.u8(tx_dip, 0), 255), B.gt_(B.add_(40, tx_plen), eff_mtu6), B.le_(tx_plen, B.mul_(max_frag6, 2))),
                   [B.act_set("_nh_dst", tx_nh),
                    B.act_set("_tx_src", eff_tx_src),
                    B.act_set("_tx_mf", max_frag6),
                    B.act_emit("ndp_resolve_tx", ip=B.var("_nh_dst"), src_mac=B.var("local_mac"), src_ip=B.var("_tx_src"),
                               pkt=_frag6_pkt(B.var("_tx_src"), tx_dip, tx_proto, B.var("frag_id6"), 0, True, B.b_slice(tx_pay, 0, B.var("_tx_mf"))),
                               vlan_tci=vlan_tci6),
                    B.act_emit("ndp_resolve_tx", ip=B.var("_nh_dst"), src_mac=B.var("local_mac"), src_ip=B.var("_tx_src"),
                               pkt=_frag6_pkt(B.var("_tx_src"), tx_dip, tx_proto, B.var("frag_id6"), B.var("_tx_mf"), False, B.b_slice(tx_pay, B.var("_tx_mf"), B.sub_(tx_plen, B.var("_tx_mf")))),
                               vlan_tci=vlan_tci6),
                    B.act_set("frag_id6", next_fid6)],
                   ["L3.IP6"]),
            B.rule("IPV6.TX_FRAG3", "READY", "READY", "l3.tx_ip6",
                   B.and_(tx_base_ok, B.ne_(B.u8(tx_dip, 0), 255), B.gt_(B.add_(40, tx_plen), eff_mtu6),
                          B.gt_(tx_plen, B.mul_(max_frag6, 2)), B.le_(tx_plen, B.mul_(max_frag6, 3))),
                   [B.act_set("_nh_dst", tx_nh),
                    B.act_set("_tx_src", eff_tx_src),
                    B.act_set("_tx_mf", max_frag6),
                    B.act_emit("ndp_resolve_tx", ip=B.var("_nh_dst"), src_mac=B.var("local_mac"), src_ip=B.var("_tx_src"),
                               pkt=_frag6_pkt(B.var("_tx_src"), tx_dip, tx_proto, B.var("frag_id6"), 0, True, B.b_slice(tx_pay, 0, B.var("_tx_mf"))),
                               vlan_tci=vlan_tci6),
                    B.act_emit("ndp_resolve_tx", ip=B.var("_nh_dst"), src_mac=B.var("local_mac"), src_ip=B.var("_tx_src"),
                               pkt=_frag6_pkt(B.var("_tx_src"), tx_dip, tx_proto, B.var("frag_id6"), B.var("_tx_mf"), True, B.b_slice(tx_pay, B.var("_tx_mf"), B.var("_tx_mf"))),
                               vlan_tci=vlan_tci6),
                    B.act_emit("ndp_resolve_tx", ip=B.var("_nh_dst"), src_mac=B.var("local_mac"), src_ip=B.var("_tx_src"),
                               pkt=_frag6_pkt(B.var("_tx_src"), tx_dip, tx_proto, B.var("frag_id6"), B.mul_(B.var("_tx_mf"), 2), False, B.b_slice(tx_pay, B.mul_(B.var("_tx_mf"), 2), B.sub_(tx_plen, B.mul_(B.var("_tx_mf"), 2)))),
                               vlan_tci=vlan_tci6),
                    B.act_set("frag_id6", next_fid6)],
                   ["L3.IP6"]),
            B.rule("IPV6.TX_DROP_BASE", "READY", "READY", "l3.tx_ip6",
                   B.not_(tx_base_ok),
                   [], ["L3.IP6"]),
            B.rule("IPV6.TX_DROP_BIG", "READY", "READY", "l3.tx_ip6",
                   B.and_(tx_base_ok, B.ne_(B.u8(tx_dip, 0), 255), B.gt_(B.add_(40, tx_plen), eff_mtu6),
                          B.gt_(tx_plen, B.mul_(max_frag6, 2)), B.gt_(tx_plen, B.mul_(max_frag6, 3))),
                   [], ["L3.IP6"]),
            B.rule("IPV6.TX_MLDV2", "READY", "READY", "l3.tx_mldv2", mld_tx_ok,
                   [B.act_emit("wire_tx", frame=_mcast6_eth_frame(B, mld_dip, B.var("local_mac"), mld_pkt, vlan_tci=vlan_tci6))],
                   ["L3.ICMP6"]),
            B.rule("IPV6.TX_MLDV2_DROP", "READY", "READY", "l3.tx_mldv2", B.not_(mld_tx_ok), [], ["L3.ICMP6"]),

            # L4 & Reassembly Errors
            B.rule("IPV6.SEND_UNREACH", "READY", "READY", "l3.send_icmp6_unreach", u6_ok,
                   [B.act_set("_nh_dst", compute_nh6(u6_peer)),
                    B.act_emit("ndp_resolve_tx", ip=B.var("_nh_dst"), src_mac=B.var("local_mac"), src_ip=B.b_slice(u6_our, 0, 16), pkt=u6_pkt, vlan_tci=vlan_tci6)],
                   ["L3.ICMP6"]),
            B.rule("IPV6.SEND_UNREACH_DROP", "READY", "READY", "l3.send_icmp6_unreach", B.not_(u6_ok), [], ["L3.ICMP6"]),
            B.rule("IPV6.SEND_TMO", "READY", "READY", "l3.send_icmp6_tmo", u6_ok,
                   [B.act_set("_nh_dst", compute_nh6(u6_peer)),
                    B.act_emit("ndp_resolve_tx", ip=B.var("_nh_dst"), src_mac=B.var("local_mac"), src_ip=B.b_slice(u6_our, 0, 16), pkt=tmo6_pkt, vlan_tci=vlan_tci6)],
                   ["L3.ICMP6"]),
            B.rule("IPV6.SEND_TMO_DROP", "READY", "READY", "l3.send_icmp6_tmo", B.not_(u6_ok), [], ["L3.ICMP6"]),
            B.rule("IPV6.SEND_TCP6_RST", "READY", "READY", "l3.send_tcp6_rst", t6_ok,
                   [B.act_set("_nh_dst", compute_nh6(t6_peer)),
                    B.act_emit("ndp_resolve_tx", ip=B.var("_nh_dst"), src_mac=B.var("local_mac"), src_ip=B.b_slice(t6_our, 0, 16), pkt=t6_pkt, vlan_tci=vlan_tci6)],
                   ["L3.IP6"]),
            B.rule("IPV6.SEND_TCP6_RST_DROP", "READY", "READY", "l3.send_tcp6_rst", B.not_(t6_ok), [], ["L3.IP6"]),
        ],
        "invariants": [
            B.inv("IPV6.LENS", B.and_(
                B.le_(B.b_len(B.var("local_mac")), 6),
                B.le_(B.b_len(B.var("ll_ip")), 16),
                B.le_(B.b_len(B.var("gua_ip")), 16),
                B.le_(B.b_len(B.var("gua_prefix")), 16),
                B.le_(B.b_len(B.var("gua2_ip")), 16),
                B.le_(B.b_len(B.var("gua2_prefix")), 16),
                B.le_(B.b_len(B.var("gateway6")), 16),
                B.le_(B.b_len(B.var("dns_ip6")), 16),
                B.le_(B.b_len(B.var("mcast6_0")), 16),
                B.le_(B.b_len(B.var("mcast6_1")), 16),
                B.le_(B.b_len(B.var("rt0_net")), 16),
                B.le_(B.b_len(B.var("rt0_gw")), 16),
                B.le_(B.b_len(B.var("rt1_net")), 16),
                B.le_(B.b_len(B.var("rt1_gw")), 16),
                B.le_(B.b_len(B.var("pmtu0_dst")), 16),
                B.le_(B.b_len(B.var("pmtu1_dst")), 16),
                B.le_(B.b_len(B.var("pmtu2_dst")), 16),
                B.le_(B.b_len(B.var("pmtu3_dst")), 16),
                B.le_(B.b_len(B.var("_dad_tgt")), 16),
                B.le_(B.b_len(B.var("_ra_sllao")), 6),
                B.le_(B.b_len(B.var("_ra_pio")), 16),
                B.le_(B.b_len(B.var("_ra_rdnss")), 16),
                B.le_(B.b_len(B.var("_nh_dst")), 16),
                B.le_(B.b_len(B.var("_tx_src")), 16),
            ), ["L3.IP6"]),
            B.inv("IPV6.BOUNDS", B.and_(
                B.ge_(B.var("mtu6"), 1280), B.le_(B.var("mtu6"), 1500),
                B.ge_(B.var("pmtu0_val"), 1280), B.le_(B.var("pmtu0_val"), 1500),
                B.ge_(B.var("pmtu1_val"), 1280), B.le_(B.var("pmtu1_val"), 1500),
                B.ge_(B.var("pmtu2_val"), 1280), B.le_(B.var("pmtu2_val"), 1500),
                B.ge_(B.var("pmtu3_val"), 1280), B.le_(B.var("pmtu3_val"), 1500),
                B.ge_(B.var("pmtu_rr"), 0), B.le_(B.var("pmtu_rr"), 3),
                B.ge_(B.var("dad_state"), 0), B.le_(B.var("dad_state"), 3),
                B.ge_(B.var("gua_state"), 0), B.le_(B.var("gua_state"), 4),
                B.ge_(B.var("gua2_state"), 0), B.le_(B.var("gua2_state"), 4),
                B.ge_(B.var("rs_retries"), 0), B.le_(B.var("rs_retries"), 3),
                B.ge_(B.var("dhcp6_xid"), 1), B.le_(B.var("dhcp6_xid"), 0xFFFFFF),
                B.ge_(B.var("gua_plen"), 0), B.le_(B.var("gua_plen"), 128),
                B.ge_(B.var("gua2_plen"), 0), B.le_(B.var("gua2_plen"), 128),
                B.ge_(B.var("rt0_plen"), 0), B.le_(B.var("rt0_plen"), 128),
                B.ge_(B.var("rt1_plen"), 0), B.le_(B.var("rt1_plen"), 128),
                B.ge_(B.var("vlan_id"), 0), B.le_(B.var("vlan_id"), 4094),
                B.ge_(B.var("vlan_pcp"), 0), B.le_(B.var("vlan_pcp"), 7),
                B.ge_(B.var("raw_enabled"), 0), B.le_(B.var("raw_enabled"), 1),
                B.ge_(B.var("tx_hlim"), 1), B.le_(B.var("tx_hlim"), 255),
            ), ["L3.IP6", "L2.VLAN", "L3.RAW"]),
        ],
    }


def build_mldv2_host(B):
    reqs = {"L3.MLD2": {"source": "spec/stack/l3-ipv6-ndp.md", "interpretation": "RFC 3810 MLDv2 host membership"}}
    zeros16 = B.bytes_lit([0] * 16)
    all_mldv2 = B.bytes_lit([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16])
    delay_ms = B.min_(B.max_(B.ev("max_resp_ms"), 10), 1000)
    match_query = B.or_(B.eq_(B.ev("group_ip"), zeros16), B.eq_(B.ev("group_ip"), B.var("group_ip")))
    join_ok = B.and_(
        B.ge_(B.ev("slot_id"), 0), B.le_(B.ev("slot_id"), 1),
        B.eq_(B.b_len(B.ev("local_ip")), 16), B.eq_(B.b_len(B.ev("group_ip")), 16),
        B.ne_(B.ev("local_ip"), zeros16), B.eq_(B.u8(B.ev("group_ip"), 0), 255),
    )
    leave_reset = [
        B.act_set("group_ip", zeros16),
        B.act_set("pending_retrans", 0),
    ]
    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "mldv2-host",
        "scope": {"terminal_states": [], "excluded": ["SSM Include/Exclude source lists"]},
        "states": ["NON_MEMBER", "DELAYING_MEMBER", "IDLE_MEMBER"],
        "initial_state": "NON_MEMBER",
        "requirements": reqs,
        "variables": {
            "slot_id": {"type": "int", "initial": 0},
            "group_ip": {"type": "bytes", "initial": [0] * 16},
            "local_ip": {"type": "bytes", "initial": [0] * 16},
            "pending_retrans": {"type": "int", "initial": 0},
        },
        "events": {
            "app.join": {"origin": "application", "fields": {"slot_id": "int", "local_ip": "bytes", "group_ip": "bytes"}},
            "app.leave": {"origin": "application", "fields": {}},
            "mld.rx_query": {"origin": "network", "fields": {"max_resp_ms": "int", "group_ip": "bytes"}},
            "tmr.report": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "tx_mldv2": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "payload": "bytes"}},
            "mcast6_sync": {"fields": {"slot": "int", "active": "int", "group_ip": "bytes"}},
        },
        "timers": {"report_timer": {"event": "tmr.report"}},
        "transitions": [
            B.rule("MLD.JOIN_NEW", "NON_MEMBER", "DELAYING_MEMBER", "app.join", join_ok,
                   [B.act_set("slot_id", B.ev("slot_id")),
                    B.act_set("local_ip", B.b_slice(B.ev("local_ip"), 0, 16)),
                    B.act_set("group_ip", B.b_slice(B.ev("group_ip"), 0, 16)),
                    B.act_set("pending_retrans", 1),
                    B.act_emit("mcast6_sync", slot=B.var("slot_id"), active=1, group_ip=B.var("group_ip")),
                    B.act_emit("tx_mldv2", src_ip=B.var("local_ip"), dst_ip=all_mldv2,
                               payload=_mldv2_report_icmp6(B, B.var("local_ip"), all_mldv2, 4, B.var("group_ip"))),
                    B.act_arm("report_timer", 200)],
                   ["L3.MLD2"]),
            B.rule("MLD.JOIN_DROP", "NON_MEMBER", "NON_MEMBER", "app.join", B.not_(join_ok), [], ["L3.MLD2"]),
            B.rule("MLD.JOIN_BUSY_DEL", "DELAYING_MEMBER", "DELAYING_MEMBER", "app.join", True, [], ["L3.MLD2"]),
            B.rule("MLD.JOIN_BUSY_IDLE", "IDLE_MEMBER", "IDLE_MEMBER", "app.join", True, [], ["L3.MLD2"]),
            B.rule("MLD.LEAVE_DEL", "DELAYING_MEMBER", "NON_MEMBER", "app.leave", True,
                   [B.act_cancel("report_timer"),
                    B.act_emit("mcast6_sync", slot=B.var("slot_id"), active=0, group_ip=zeros16),
                    B.act_emit("tx_mldv2", src_ip=B.var("local_ip"), dst_ip=all_mldv2,
                               payload=_mldv2_report_icmp6(B, B.var("local_ip"), all_mldv2, 3, B.var("group_ip"))),
                    *leave_reset],
                   ["L3.MLD2"]),
            B.rule("MLD.LEAVE_IDLE", "IDLE_MEMBER", "NON_MEMBER", "app.leave", True,
                   [B.act_emit("mcast6_sync", slot=B.var("slot_id"), active=0, group_ip=zeros16),
                    B.act_emit("tx_mldv2", src_ip=B.var("local_ip"), dst_ip=all_mldv2,
                               payload=_mldv2_report_icmp6(B, B.var("local_ip"), all_mldv2, 3, B.var("group_ip"))),
                    *leave_reset],
                   ["L3.MLD2"]),
            B.rule("MLD.LEAVE_NON", "NON_MEMBER", "NON_MEMBER", "app.leave", True, [], ["L3.MLD2"]),
            B.rule("MLD.RX_QUERY_IDLE", "IDLE_MEMBER", "DELAYING_MEMBER", "mld.rx_query", match_query,
                   [B.act_set("pending_retrans", 0), B.act_arm("report_timer", delay_ms)], ["L3.MLD2"]),
            B.rule("MLD.RX_QUERY_IDLE_IGN", "IDLE_MEMBER", "IDLE_MEMBER", "mld.rx_query", B.not_(match_query), [], ["L3.MLD2"]),
            B.rule("MLD.RX_QUERY_DEL_IGN", "DELAYING_MEMBER", "DELAYING_MEMBER", "mld.rx_query", True, [], ["L3.MLD2"]),
            B.rule("MLD.RX_QUERY_NON", "NON_MEMBER", "NON_MEMBER", "mld.rx_query", True, [], ["L3.MLD2"]),
            B.rule("MLD.TMR_RETRANS", "DELAYING_MEMBER", "IDLE_MEMBER", "tmr.report", B.gt_(B.var("pending_retrans"), 0),
                   [B.act_set("pending_retrans", 0),
                    B.act_emit("tx_mldv2", src_ip=B.var("local_ip"), dst_ip=all_mldv2,
                               payload=_mldv2_report_icmp6(B, B.var("local_ip"), all_mldv2, 4, B.var("group_ip")))],
                   ["L3.MLD2"]),
            B.rule("MLD.TMR_QUERY_RESP", "DELAYING_MEMBER", "IDLE_MEMBER", "tmr.report", B.le_(B.var("pending_retrans"), 0),
                   [B.act_emit("tx_mldv2", src_ip=B.var("local_ip"), dst_ip=all_mldv2,
                               payload=_mldv2_report_icmp6(B, B.var("local_ip"), all_mldv2, 2, B.var("group_ip")))],
                   ["L3.MLD2"]),
            B.rule("MLD.TMR_NOOP_IDLE", "IDLE_MEMBER", "IDLE_MEMBER", "tmr.report", True, [], ["L3.MLD2"]),
            B.rule("MLD.TMR_NOOP_NON", "NON_MEMBER", "NON_MEMBER", "tmr.report", True, [], ["L3.MLD2"]),
        ],
        "invariants": [
            B.inv("MLD.LEN", B.and_(
                B.eq_(B.b_len(B.var("group_ip")), 16),
                B.eq_(B.b_len(B.var("local_ip")), 16),
                B.ge_(B.var("slot_id"), 0), B.le_(B.var("slot_id"), 1),
                B.ge_(B.var("pending_retrans"), 0), B.le_(B.var("pending_retrans"), 1),
            ), ["L3.MLD2"]),
        ],
    }


def build_dhcpv6_client(B):
    reqs = {"CTRL.DHCP6": {"source": "spec/stack/l3-ipv6-ndp.md", "interpretation": "RFC 8415 DHCPv6 stateless/stateful client"}}
    zeros16 = B.bytes_lit([0] * 16)
    all_dhcp6 = B.bytes_lit([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2])

    def build_dhcp6_pkt(msg_type, src_ll, mac_e, xid_e, include_srv, include_ia, include_addr):
        xid3 = B.b_slice(B.pack32be(xid_e), 1, 3)
        cid_opt = B.b_concat(B.bytes_lit([0, 1, 0, 10, 0, 3, 0, 1]), mac_e)
        sid_opt = B.b_concat(B.bytes_lit([0, 2]), B.pack16be(B.b_len(B.var("server_duid"))), B.var("server_duid")) if include_srv else B.bytes_lit([])
        if include_ia and include_addr:
            ia_opt = B.b_concat(
                B.bytes_lit([0, 3, 0, 40, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 24]),
                B.var("ia_ip"),
                B.pack32be(B.var("pref_lt")),
                B.pack32be(B.var("valid_lt")),
            )
        elif include_ia:
            ia_opt = B.bytes_lit([0, 3, 0, 12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0])
        else:
            ia_opt = B.bytes_lit([])
        oro_opt = B.bytes_lit([0, 6, 0, 2, 0, 23]) if msg_type != 8 else B.bytes_lit([])
        et_opt = B.bytes_lit([0, 8, 0, 2, 0, 0])
        msg = B.b_concat(B.pack8(msg_type), xid3, cid_opt, sid_opt, ia_opt, oro_opt, et_opt)
        return _udp_build_pkt(B, src_ll, all_dhcp6, 546, 547, msg)

    p = B.ev("payload")
    plen = B.b_len(p)
    rx_mtype = B.u8(p, 0)
    rx_xid_match = B.eq_(B.b_slice(p, 1, 3), B.b_slice(B.pack32be(B.var("xid")), 1, 3))
    base_rx = B.and_(B.ge_(plen, 4), rx_xid_match)

    def scan_dhcp6_opts(include_srv, include_ia):
        off_v = B.var("_opt_off")
        c_v = B.var("_opt_c")
        l_v = B.var("_opt_l")
        in_opt = B.and_(B.ge_(off_v, 4), B.lt_(off_v, plen))
        fit_hdr = B.and_(in_opt, B.le_(B.add_(off_v, 4), plen))
        vp = B.add_(off_v, 4)
        ia_off = B.add_(vp, 16)
        fit_body = B.and_(fit_hdr, B.ge_(l_v, 0), B.le_(B.add_(vp, l_v), plen))
        is_srv = B.and_(fit_body, B.eq_(c_v, 2), B.ge_(l_v, 1), B.le_(l_v, 32))
        is_dns = B.and_(fit_body, B.eq_(c_v, 23), B.ge_(l_v, 16), B.le_(B.add_(vp, 16), plen))
        is_ia = B.and_(fit_body, B.eq_(c_v, 3), B.ge_(l_v, 12))
        is_iaaddr = B.and_(
            is_ia, B.ge_(l_v, 40), B.le_(B.add_(ia_off, 16), plen),
            B.eq_(B.u16be(p, B.add_(vp, 12)), 5), B.ge_(B.u16be(p, B.add_(vp, 14)), 24),
        )
        raw_t1 = B.u32be_int(p, B.add_(vp, 4))
        raw_t2 = B.u32be_int(p, B.add_(vp, 8))
        raw_pl = B.u32be_int(p, B.add_(vp, 32))
        raw_vl = B.u32be_int(p, B.add_(vp, 36))
        pos_bnd = lambda raw, cur: B.min_(86400, B.ite_(B.ge_(raw, 1), raw, cur))
        nn_bnd = lambda raw: B.min_(86400, B.ite_(B.ge_(raw, 0), raw, 0))
        step_v = B.ite_(fit_body, B.add_(4, l_v), 0)
        acts = [B.act_set("_opt_off", 4)]
        for _ in range(6):
            acts.extend([
                B.act_set("_opt_c", B.ite_(fit_hdr, B.u16be(p, off_v), 0)),
                B.act_set("_opt_l", B.ite_(fit_hdr, B.u16be(p, B.add_(off_v, 2)), 0)),
            ])
            if include_srv:
                acts.append(B.act_set("server_duid", B.ite_(is_srv, B.b_slice(p, vp, B.min_(32, l_v)), B.var("server_duid"))))
            acts.append(B.act_set("dns_ip", B.ite_(is_dns, B.b_slice(p, vp, 16), B.var("dns_ip"))))
            if include_ia:
                acts.extend([
                    B.act_set("t1_s", B.ite_(is_ia, pos_bnd(raw_t1, B.var("t1_s")), B.var("t1_s"))),
                    B.act_set("t2_s", B.ite_(is_ia, pos_bnd(raw_t2, B.var("t2_s")), B.var("t2_s"))),
                    B.act_set("ia_ip", B.ite_(is_iaaddr, B.b_slice(p, ia_off, 16), B.var("ia_ip"))),
                    B.act_set("pref_lt", B.ite_(is_iaaddr, nn_bnd(raw_pl), B.var("pref_lt"))),
                    B.act_set("valid_lt", B.ite_(is_iaaddr, pos_bnd(raw_vl, B.var("valid_lt")), B.var("valid_lt"))),
                ])
            acts.append(B.act_set("_opt_off", B.add_(off_v, step_v)))
        return acts

    start_ok = B.and_(
        B.eq_(B.b_len(B.ev("mac")), 6), B.eq_(B.b_len(B.ev("ll_ip")), 16),
        B.ne_(B.ev("ll_ip"), zeros16), B.ge_(B.ev("xid"), 1), B.le_(B.ev("xid"), 0xFFFFFF),
        B.ge_(B.ev("mode"), 0), B.le_(B.ev("mode"), 1),
    )
    next_xid = B.ite_(B.ge_(B.var("xid"), 0xFFFFFF), 1, B.add_(B.var("xid"), 1))
    t1_ms = B.mul_(B.min_(60, B.var("t1_s")), 1000)
    t2_wait_ms = B.mul_(B.add_(1, B.min_(59, B.sub_(B.var("t2_s"), B.min_(B.var("t1_s"), B.var("t2_s"))))), 1000)
    exp_wait_ms = B.mul_(B.add_(1, B.min_(59, B.sub_(B.var("valid_lt"), B.min_(B.var("t2_s"), B.var("valid_lt"))))), 1000)

    ev_mac = B.b_slice(B.ev("mac"), 0, 6)
    ev_ll = B.b_slice(B.ev("ll_ip"), 0, 16)
    pkt_inforeq_start = build_dhcp6_pkt(11, ev_ll, ev_mac, B.ev("xid"), False, False, False)
    pkt_solicit_start = build_dhcp6_pkt(1, ev_ll, ev_mac, B.ev("xid"), False, True, False)
    pkt_inforeq_v = build_dhcp6_pkt(11, B.var("ll_ip"), B.var("client_mac"), B.var("xid"), False, False, False)
    pkt_solicit_v = build_dhcp6_pkt(1, B.var("ll_ip"), B.var("client_mac"), B.var("xid"), False, True, False)
    pkt_request_v = build_dhcp6_pkt(3, B.var("ll_ip"), B.var("client_mac"), B.var("xid"), True, True, True)
    pkt_renew_v = build_dhcp6_pkt(5, B.var("ll_ip"), B.var("client_mac"), next_xid, True, True, True)
    pkt_renew_retry = build_dhcp6_pkt(5, B.var("ll_ip"), B.var("client_mac"), B.var("xid"), True, True, True)
    pkt_rebind_v = build_dhcp6_pkt(6, B.var("ll_ip"), B.var("client_mac"), next_xid, False, True, True)
    pkt_rebind_retry = build_dhcp6_pkt(6, B.var("ll_ip"), B.var("client_mac"), B.var("xid"), False, True, True)
    pkt_release_v = build_dhcp6_pkt(8, B.var("ll_ip"), B.var("client_mac"), next_xid, True, True, True)

    release_reset = [
        B.act_set("xid", next_xid),
        B.act_set("ia_ip", zeros16),
        B.act_set("server_duid", B.bytes_lit([])),
        B.act_set("retries", 0),
        B.act_emit("lease6_released"),
    ]

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "dhcpv6-client",
        "scope": {"terminal_states": [], "excluded": ["Prefix Delegation IA_PD", "RFC 8415 options > 6"]},
        "states": ["INIT", "INFO_REQ", "INFO_DONE", "SOLICITING", "REQUESTING", "BOUND", "RENEWING", "REBINDING"],
        "initial_state": "INIT",
        "requirements": reqs,
        "variables": {
            "mode": {"type": "int", "initial": 0},
            "xid": {"type": "int", "initial": 1},
            "retries": {"type": "int", "initial": 0},
            "t1_s": {"type": "int", "initial": 30},
            "t2_s": {"type": "int", "initial": 48},
            "pref_lt": {"type": "int", "initial": 60},
            "valid_lt": {"type": "int", "initial": 120},
            "_opt_off": {"type": "int", "initial": 4},
            "_opt_c": {"type": "int", "initial": 0},
            "_opt_l": {"type": "int", "initial": 0},
            "client_mac": {"type": "bytes", "initial": [2, 0, 0, 0, 0, 1]},
            "ll_ip": {"type": "bytes", "initial": [0] * 16},
            "server_duid": {"type": "bytes", "initial": []},
            "ia_ip": {"type": "bytes", "initial": [0] * 16},
            "dns_ip": {"type": "bytes", "initial": [0] * 16},
        },
        "events": {
            "dhcp6.start": {"origin": "application", "fields": {"mac": "bytes", "ll_ip": "bytes", "mode": "int", "xid": "int"}},
            "dhcp6.rx": {"origin": "network", "fields": {"src_ip": "bytes", "payload": "bytes"}},
            "dhcp6.release": {"origin": "application", "fields": {}},
            "dhcp6.retry_tmr": {"origin": "timer", "fields": {}},
            "dhcp6.lease_tmr": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "tx_ip6": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes"}},
            "lease6_assigned": {"fields": {"gua_ip": "bytes", "dns_ip": "bytes", "pref_lt": "int", "valid_lt": "int", "stateful": "int"}},
            "lease6_released": {"fields": {}},
        },
        "timers": {
            "retry_timer": {"event": "dhcp6.retry_tmr"},
            "lease_timer": {"event": "dhcp6.lease_tmr"},
        },
        "transitions": [
            B.rule("DHCP6.START_INFO", "INIT", "INFO_REQ", "dhcp6.start",
                   B.and_(start_ok, B.eq_(B.ev("mode"), 0)),
                   [B.act_set("client_mac", ev_mac), B.act_set("ll_ip", ev_ll),
                    B.act_set("mode", 0), B.act_set("xid", B.ev("xid")), B.act_set("retries", 0),
                    B.act_set("dns_ip", zeros16),
                    B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip6", src_ip=ev_ll, dst_ip=all_dhcp6, proto=17, payload=pkt_inforeq_start)],
                   ["CTRL.DHCP6"]),
            B.rule("DHCP6.START_STATEFUL", "INIT", "SOLICITING", "dhcp6.start",
                   B.and_(start_ok, B.eq_(B.ev("mode"), 1)),
                   [B.act_set("client_mac", ev_mac), B.act_set("ll_ip", ev_ll),
                    B.act_set("mode", 1), B.act_set("xid", B.ev("xid")), B.act_set("retries", 0),
                    B.act_set("ia_ip", zeros16), B.act_set("dns_ip", zeros16),
                    B.act_set("server_duid", B.bytes_lit([])),
                    B.act_set("t1_s", 30), B.act_set("t2_s", 48),
                    B.act_set("pref_lt", 60), B.act_set("valid_lt", 120),
                    B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip6", src_ip=ev_ll, dst_ip=all_dhcp6, proto=17, payload=pkt_solicit_start)],
                   ["CTRL.DHCP6"]),
            B.rule("DHCP6.START_DROP", "INIT", "INIT", "dhcp6.start", B.not_(start_ok), [], ["CTRL.DHCP6"]),
            *[B.rule(f"DHCP6.START_BUSY_{st}", st, st, "dhcp6.start", True, [], ["CTRL.DHCP6"])
              for st in ("INFO_REQ", "INFO_DONE", "SOLICITING", "REQUESTING", "BOUND", "RENEWING", "REBINDING")],

            # RX handling
            B.rule("DHCP6.INFO_REPLY", "INFO_REQ", "INFO_DONE", "dhcp6.rx",
                   B.and_(base_rx, B.eq_(rx_mtype, 7)),
                   [B.act_cancel("retry_timer"),
                    *scan_dhcp6_opts(False, False),
                    B.act_emit("lease6_assigned", gua_ip=zeros16, dns_ip=B.var("dns_ip"), pref_lt=0, valid_lt=0, stateful=0)],
                   ["CTRL.DHCP6"]),
            B.rule("DHCP6.ADVERTISE", "SOLICITING", "REQUESTING", "dhcp6.rx",
                   B.and_(base_rx, B.eq_(rx_mtype, 2)),
                   [*scan_dhcp6_opts(True, True),
                    B.act_set("retries", 0),
                    B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip6", src_ip=B.var("ll_ip"), dst_ip=all_dhcp6, proto=17, payload=pkt_request_v)],
                   ["CTRL.DHCP6"]),
            B.rule("DHCP6.REPLY_REQ", "REQUESTING", "BOUND", "dhcp6.rx",
                   B.and_(base_rx, B.eq_(rx_mtype, 7)),
                   [B.act_cancel("retry_timer"),
                    *scan_dhcp6_opts(False, True),
                    B.act_arm("lease_timer", t1_ms),
                    B.act_emit("lease6_assigned", gua_ip=B.var("ia_ip"), dns_ip=B.var("dns_ip"),
                               pref_lt=B.var("pref_lt"), valid_lt=B.var("valid_lt"), stateful=1)],
                   ["CTRL.DHCP6"]),
            B.rule("DHCP6.REPLY_RENEW", "RENEWING", "BOUND", "dhcp6.rx",
                   B.and_(base_rx, B.eq_(rx_mtype, 7)),
                   [B.act_cancel("retry_timer"),
                    *scan_dhcp6_opts(False, True),
                    B.act_arm("lease_timer", t1_ms),
                    B.act_emit("lease6_assigned", gua_ip=B.var("ia_ip"), dns_ip=B.var("dns_ip"),
                               pref_lt=B.var("pref_lt"), valid_lt=B.var("valid_lt"), stateful=1)],
                   ["CTRL.DHCP6"]),
            B.rule("DHCP6.REPLY_REBIND", "REBINDING", "BOUND", "dhcp6.rx",
                   B.and_(base_rx, B.eq_(rx_mtype, 7)),
                   [B.act_cancel("retry_timer"),
                    *scan_dhcp6_opts(True, True),
                    B.act_arm("lease_timer", t1_ms),
                    B.act_emit("lease6_assigned", gua_ip=B.var("ia_ip"), dns_ip=B.var("dns_ip"),
                               pref_lt=B.var("pref_lt"), valid_lt=B.var("valid_lt"), stateful=1)],
                   ["CTRL.DHCP6"]),
            B.rule("DHCP6.RX_IGN_INFO_REQ", "INFO_REQ", "INFO_REQ", "dhcp6.rx",
                   B.not_(B.and_(base_rx, B.eq_(rx_mtype, 7))), [], ["CTRL.DHCP6"]),
            B.rule("DHCP6.RX_IGN_SOL", "SOLICITING", "SOLICITING", "dhcp6.rx",
                   B.not_(B.and_(base_rx, B.eq_(rx_mtype, 2))), [], ["CTRL.DHCP6"]),
            B.rule("DHCP6.RX_IGN_REQ", "REQUESTING", "REQUESTING", "dhcp6.rx",
                   B.not_(B.and_(base_rx, B.eq_(rx_mtype, 7))), [], ["CTRL.DHCP6"]),
            B.rule("DHCP6.RX_IGN_RENEW", "RENEWING", "RENEWING", "dhcp6.rx",
                   B.not_(B.and_(base_rx, B.eq_(rx_mtype, 7))), [], ["CTRL.DHCP6"]),
            B.rule("DHCP6.RX_IGN_REBIND", "REBINDING", "REBINDING", "dhcp6.rx",
                   B.not_(B.and_(base_rx, B.eq_(rx_mtype, 7))), [], ["CTRL.DHCP6"]),
            *[B.rule(f"DHCP6.RX_IGN_{st}", st, st, "dhcp6.rx", True, [], ["CTRL.DHCP6"])
              for st in ("INIT", "INFO_DONE", "BOUND")],

            # Release
            *[B.rule(f"DHCP6.RELEASE_{st}", st, "INIT", "dhcp6.release", True,
                     [B.act_cancel("retry_timer"), B.act_cancel("lease_timer"),
                      B.act_emit("tx_ip6", src_ip=B.var("ll_ip"), dst_ip=all_dhcp6, proto=17, payload=pkt_release_v),
                      *release_reset],
                     ["CTRL.DHCP6"])
              for st in ("BOUND", "RENEWING", "REBINDING")],
            *[B.rule(f"DHCP6.RELEASE_RST_{st}", st, "INIT", "dhcp6.release", True,
                     [B.act_cancel("retry_timer"), B.act_cancel("lease_timer"), B.act_set("retries", 0)],
                     ["CTRL.DHCP6"])
              for st in ("INIT", "INFO_REQ", "INFO_DONE", "SOLICITING", "REQUESTING")],

            # Retransmit timer
            B.rule("DHCP6.RETRY_INFO", "INFO_REQ", "INFO_REQ", "dhcp6.retry_tmr", B.lt_(B.var("retries"), 4),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)), B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip6", src_ip=B.var("ll_ip"), dst_ip=all_dhcp6, proto=17, payload=pkt_inforeq_v)], ["CTRL.DHCP6"]),
            B.rule("DHCP6.FAIL_INFO", "INFO_REQ", "INIT", "dhcp6.retry_tmr", B.ge_(B.var("retries"), 4), [], ["CTRL.DHCP6"]),
            B.rule("DHCP6.RETRY_SOL", "SOLICITING", "SOLICITING", "dhcp6.retry_tmr", B.lt_(B.var("retries"), 4),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)), B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip6", src_ip=B.var("ll_ip"), dst_ip=all_dhcp6, proto=17, payload=pkt_solicit_v)], ["CTRL.DHCP6"]),
            B.rule("DHCP6.FAIL_SOL", "SOLICITING", "INIT", "dhcp6.retry_tmr", B.ge_(B.var("retries"), 4), [], ["CTRL.DHCP6"]),
            B.rule("DHCP6.RETRY_REQ", "REQUESTING", "REQUESTING", "dhcp6.retry_tmr", B.lt_(B.var("retries"), 4),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)), B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip6", src_ip=B.var("ll_ip"), dst_ip=all_dhcp6, proto=17, payload=pkt_request_v)], ["CTRL.DHCP6"]),
            B.rule("DHCP6.FAIL_REQ", "REQUESTING", "SOLICITING", "dhcp6.retry_tmr", B.ge_(B.var("retries"), 4), [], ["CTRL.DHCP6"]),
            B.rule("DHCP6.RETRY_RENEW", "RENEWING", "RENEWING", "dhcp6.retry_tmr", B.lt_(B.var("retries"), 4),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)), B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip6", src_ip=B.var("ll_ip"), dst_ip=all_dhcp6, proto=17, payload=pkt_renew_retry)], ["CTRL.DHCP6"]),
            B.rule("DHCP6.RETRY_RENEW_MAX", "RENEWING", "RENEWING", "dhcp6.retry_tmr", B.ge_(B.var("retries"), 4), [], ["CTRL.DHCP6"]),
            B.rule("DHCP6.RETRY_REBIND", "REBINDING", "REBINDING", "dhcp6.retry_tmr", B.lt_(B.var("retries"), 4),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)), B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip6", src_ip=B.var("ll_ip"), dst_ip=all_dhcp6, proto=17, payload=pkt_rebind_retry)], ["CTRL.DHCP6"]),
            B.rule("DHCP6.RETRY_REBIND_MAX", "REBINDING", "REBINDING", "dhcp6.retry_tmr", B.ge_(B.var("retries"), 4), [], ["CTRL.DHCP6"]),
            *[B.rule(f"DHCP6.RETRY_NOOP_{st}", st, st, "dhcp6.retry_tmr", True, [], ["CTRL.DHCP6"])
              for st in ("INIT", "INFO_DONE", "BOUND")],

            # Lease lifecycle timer (T1 -> T2 -> Expire)
            B.rule("DHCP6.TMR_T1_RENEW", "BOUND", "RENEWING", "dhcp6.lease_tmr", True,
                   [B.act_set("retries", 0),
                    B.act_emit("tx_ip6", src_ip=B.var("ll_ip"), dst_ip=all_dhcp6, proto=17, payload=pkt_renew_v),
                    B.act_set("xid", next_xid),
                    B.act_arm("retry_timer", 1000),
                    B.act_arm("lease_timer", t2_wait_ms)],
                   ["CTRL.DHCP6"]),
            B.rule("DHCP6.TMR_T2_REBIND", "RENEWING", "REBINDING", "dhcp6.lease_tmr", True,
                   [B.act_set("retries", 0),
                    B.act_emit("tx_ip6", src_ip=B.var("ll_ip"), dst_ip=all_dhcp6, proto=17, payload=pkt_rebind_v),
                    B.act_set("xid", next_xid),
                    B.act_arm("retry_timer", 1000),
                    B.act_arm("lease_timer", exp_wait_ms)],
                   ["CTRL.DHCP6"]),
            B.rule("DHCP6.TMR_EXPIRE", "REBINDING", "INIT", "dhcp6.lease_tmr", True,
                   [B.act_cancel("retry_timer"), *release_reset],
                   ["CTRL.DHCP6"]),
            *[B.rule(f"DHCP6.LEASE_NOOP_{st}", st, st, "dhcp6.lease_tmr", True, [], ["CTRL.DHCP6"])
              for st in ("INIT", "INFO_REQ", "INFO_DONE", "SOLICITING", "REQUESTING")],
        ],
        "invariants": [
            B.inv("DHCP6.LENS", B.and_(
                B.eq_(B.b_len(B.var("client_mac")), 6),
                B.eq_(B.b_len(B.var("ll_ip")), 16),
                B.le_(B.b_len(B.var("server_duid")), 32),
                B.eq_(B.b_len(B.var("ia_ip")), 16),
                B.eq_(B.b_len(B.var("dns_ip")), 16),
            ), ["CTRL.DHCP6"]),
            B.inv("DHCP6.BOUNDS", B.and_(
                B.ge_(B.var("mode"), 0), B.le_(B.var("mode"), 1),
                B.ge_(B.var("xid"), 1), B.le_(B.var("xid"), 0xFFFFFF),
                B.ge_(B.var("retries"), 0), B.le_(B.var("retries"), 4),
                B.ge_(B.var("t1_s"), 1), B.le_(B.var("t1_s"), 86400),
                B.ge_(B.var("t2_s"), 1), B.le_(B.var("t2_s"), 86400),
                B.ge_(B.var("pref_lt"), 0), B.le_(B.var("pref_lt"), 86400),
                B.ge_(B.var("valid_lt"), 0), B.le_(B.var("valid_lt"), 86400),
            ), ["CTRL.DHCP6"]),
        ],
    }


def build_autoip_client(B):
    reqs = {
        "CTRL.AUTOIP": {
            "source": "spec/stack/ctrl-autoip-sntp.md",
            "interpretation": "RFC 3927 IPv4 Link-Local AutoIP (3 probes, 2 GARPs, conflict backoff, DHCP preemption)",
        }
    }
    zero4 = B.bytes_lit([0, 0, 0, 0])
    zeros6 = B.bytes_lit([0, 0, 0, 0, 0, 0])
    bcast_mac = B.bytes_lit([255, 255, 255, 255, 255, 255])
    ll_mask = B.bytes_lit([255, 255, 0, 0])

    seed_b = B.pack32be(B.ev("seed"))
    raw_hi = B.u8(seed_b, 2)
    hi0 = B.clamp_(raw_hi, 1, 254)
    lo0 = B.clamp_(B.u8(seed_b, 3), 0, 255)
    cand0 = B.b_concat(B.bytes_lit([169, 254]), B.pack8(hi0), B.pack8(lo0))
    ev_mac6 = B.b_slice(B.ev("mac"), 0, 6)
    valid_start = B.and_(
        B.eq_(B.b_len(B.ev("mac")), 6),
        B.ge_(B.ev("vlan_tci"), 0),
        B.le_(B.ev("vlan_tci"), 65535),
    )

    valid_arp = B.and_(
        B.eq_(B.b_len(B.ev("spa")), 4),
        B.eq_(B.b_len(B.ev("tpa")), 4),
        B.eq_(B.b_len(B.ev("sha")), 6),
    )
    spa4 = B.b_slice(B.ev("spa"), 0, 4)
    tpa4 = B.b_slice(B.ev("tpa"), 0, 4)
    sha6 = B.b_slice(B.ev("sha"), 0, 6)
    probe_conflict = B.and_(
        valid_arp,
        B.or_(
            B.eq_(spa4, B.var("cand_ip")),
            B.and_(B.eq_(tpa4, B.var("cand_ip")), B.ne_(sha6, B.var("local_mac"))),
        ),
    )
    defend_conflict = B.and_(valid_arp, B.eq_(spa4, B.var("cand_ip")), B.ne_(sha6, B.var("local_mac")))

    next_lo = B.ite_(B.ge_(B.var("cand_lo"), 255), 0, B.add_(B.var("cand_lo"), 1))
    next_hi = B.ite_(
        B.ge_(B.var("cand_lo"), 255),
        B.ite_(B.ge_(B.var("cand_hi"), 254), 1, B.add_(B.var("cand_hi"), 1)),
        B.var("cand_hi"),
    )
    next_cand = B.b_concat(B.bytes_lit([169, 254]), B.pack8(next_hi), B.pack8(next_lo))
    next_conf = B.min_(B.add_(B.var("conflicts"), 1), 10)
    backoff_ms = B.ite_(B.ge_(B.var("conflicts"), 10), 1000, 200)

    def probe_frame(mac_e, ip_e, vtci_e):
        return _arp_frame(B, 1, mac_e, zero4, zeros6, ip_e, bcast_mac, vlan_tci=vtci_e)

    def garp_frame(mac_e, ip_e, vtci_e):
        return _arp_frame(B, 1, mac_e, ip_e, zeros6, ip_e, bcast_mac, vlan_tci=vtci_e)

    start_acts = [
        B.act_cancel("step_timer"),
        B.act_set("local_mac", ev_mac6),
        B.act_set("cand_hi", hi0),
        B.act_set("cand_lo", lo0),
        B.act_set("cand_ip", cand0),
        B.act_set("probe_num", 1),
        B.act_set("announce_num", 0),
        B.act_set("conflicts", 0),
        B.act_set("vlan_tci", B.ev("vlan_tci")),
        B.act_arm("step_timer", 200),
        B.act_emit("wire_tx", frame=probe_frame(ev_mac6, cand0, B.ev("vlan_tci"))),
    ]

    conflict_restart_acts = [
        B.act_cancel("step_timer"),
        B.act_set("cand_hi", next_hi),
        B.act_set("cand_lo", next_lo),
        B.act_set("cand_ip", next_cand),
        B.act_set("probe_num", 1),
        B.act_set("announce_num", 0),
        B.act_set("conflicts", next_conf),
        B.act_arm("step_timer", backoff_ms),
        B.act_emit("wire_tx", frame=probe_frame(B.var("local_mac"), next_cand, B.var("vlan_tci"))),
    ]

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "autoip-client",
        "scope": {"terminal_states": [], "excluded": ["Multi-interface IPv4LL", "Rate-limit delay >10 conflicts"]},
        "states": ["OFF", "PROBING", "ANNOUNCING", "BOUND"],
        "initial_state": "OFF",
        "requirements": reqs,
        "variables": {
            "local_mac": {"type": "bytes", "initial": [2, 0, 0, 0, 0, 1]},
            "cand_ip": {"type": "bytes", "initial": [169, 254, 1, 0]},
            "cand_hi": {"type": "int", "initial": 1},
            "cand_lo": {"type": "int", "initial": 0},
            "probe_num": {"type": "int", "initial": 0},
            "announce_num": {"type": "int", "initial": 0},
            "conflicts": {"type": "int", "initial": 0},
            "vlan_tci": {"type": "int", "initial": 0},
        },
        "events": {
            "autoip.start": {"origin": "application", "fields": {"mac": "bytes", "seed": "int", "vlan_tci": "int"}},
            "autoip.stop": {"origin": "application", "fields": {}},
            "autoip.arp_rx": {"origin": "network", "fields": {"op": "int", "spa": "bytes", "tpa": "bytes", "sha": "bytes"}},
            "autoip.tmr": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "wire_tx": {"fields": {"frame": "bytes"}},
            "autoip_bound": {"fields": {"ip": "bytes", "mask": "bytes", "gw": "bytes", "dns_ip": "bytes"}},
            "autoip_relinquish": {"fields": {"ip": "bytes", "mask": "bytes", "gw": "bytes", "dns_ip": "bytes"}},
            "autoip_stopped": {"fields": {}},
        },
        "timers": {"step_timer": {"event": "autoip.tmr"}},
        "transitions": [
            *[B.rule(f"AUTOIP.START_{st}", st, "PROBING", "autoip.start", valid_start, start_acts, ["CTRL.AUTOIP"])
              for st in ("OFF", "PROBING", "ANNOUNCING", "BOUND")],
            *[B.rule(f"AUTOIP.START_BAD_{st}", st, st, "autoip.start", B.not_(valid_start), [], ["CTRL.AUTOIP"])
              for st in ("OFF", "PROBING", "ANNOUNCING", "BOUND")],

            *[B.rule(f"AUTOIP.STOP_{st}", st, "OFF", "autoip.stop", True,
                     [B.act_cancel("step_timer"),
                      B.act_set("probe_num", 0),
                      B.act_set("announce_num", 0),
                      B.act_emit("autoip_stopped")],
                     ["CTRL.AUTOIP"])
              for st in ("PROBING", "ANNOUNCING", "BOUND")],
            B.rule("AUTOIP.STOP_OFF", "OFF", "OFF", "autoip.stop", True, [], ["CTRL.AUTOIP"]),

            B.rule("AUTOIP.PROBE_NEXT", "PROBING", "PROBING", "autoip.tmr",
                   B.lt_(B.var("probe_num"), 3),
                   [B.act_set("probe_num", B.add_(B.var("probe_num"), 1)),
                    B.act_arm("step_timer", 200),
                    B.act_emit("wire_tx", frame=probe_frame(B.var("local_mac"), B.var("cand_ip"), B.var("vlan_tci")))],
                   ["CTRL.AUTOIP"]),
            B.rule("AUTOIP.PROBE_DONE", "PROBING", "ANNOUNCING", "autoip.tmr",
                   B.ge_(B.var("probe_num"), 3),
                   [B.act_set("announce_num", 1),
                    B.act_arm("step_timer", 200),
                    B.act_emit("wire_tx", frame=garp_frame(B.var("local_mac"), B.var("cand_ip"), B.var("vlan_tci")))],
                   ["CTRL.AUTOIP"]),
            B.rule("AUTOIP.ANNOUNCE_NEXT", "ANNOUNCING", "ANNOUNCING", "autoip.tmr",
                   B.lt_(B.var("announce_num"), 2),
                   [B.act_set("announce_num", 2),
                    B.act_arm("step_timer", 200),
                    B.act_emit("wire_tx", frame=garp_frame(B.var("local_mac"), B.var("cand_ip"), B.var("vlan_tci")))],
                   ["CTRL.AUTOIP"]),
            B.rule("AUTOIP.ANNOUNCE_BOUND", "ANNOUNCING", "BOUND", "autoip.tmr",
                   B.ge_(B.var("announce_num"), 2),
                   [B.act_emit("autoip_bound", ip=B.var("cand_ip"), mask=ll_mask, gw=zero4, dns_ip=zero4)],
                   ["CTRL.AUTOIP"]),
            B.rule("AUTOIP.TMR_NOOP_OFF", "OFF", "OFF", "autoip.tmr", True, [], ["CTRL.AUTOIP"]),
            B.rule("AUTOIP.TMR_NOOP_BOUND", "BOUND", "BOUND", "autoip.tmr", True, [], ["CTRL.AUTOIP"]),

            B.rule("AUTOIP.ARP_OFF", "OFF", "OFF", "autoip.arp_rx", True, [], ["CTRL.AUTOIP"]),
            *[B.rule(f"AUTOIP.CONFLICT_{st}", st, "PROBING", "autoip.arp_rx", probe_conflict,
                     conflict_restart_acts, ["CTRL.AUTOIP"])
              for st in ("PROBING", "ANNOUNCING")],
            *[B.rule(f"AUTOIP.ARP_IGNORE_{st}", st, st, "autoip.arp_rx", B.not_(probe_conflict), [], ["CTRL.AUTOIP"])
              for st in ("PROBING", "ANNOUNCING")],
            B.rule("AUTOIP.DEFEND_CONFLICT", "BOUND", "PROBING", "autoip.arp_rx", defend_conflict,
                   [B.act_emit("autoip_relinquish", ip=zero4, mask=ll_mask, gw=zero4, dns_ip=zero4),
                    B.act_emit("autoip_stopped"),
                    *conflict_restart_acts],
                   ["CTRL.AUTOIP"]),
            B.rule("AUTOIP.ARP_IGNORE_BOUND", "BOUND", "BOUND", "autoip.arp_rx",
                   B.not_(defend_conflict), [], ["CTRL.AUTOIP"]),
        ],
        "invariants": [
            B.inv("AUTOIP.LENS", B.and_(
                B.eq_(B.b_len(B.var("local_mac")), 6),
                B.eq_(B.b_len(B.var("cand_ip")), 4),
            ), ["CTRL.AUTOIP"]),
            B.inv("AUTOIP.BOUNDS", B.and_(
                B.ge_(B.var("cand_hi"), 1), B.le_(B.var("cand_hi"), 254),
                B.ge_(B.var("cand_lo"), 0), B.le_(B.var("cand_lo"), 255),
                B.ge_(B.var("probe_num"), 0), B.le_(B.var("probe_num"), 3),
                B.ge_(B.var("announce_num"), 0), B.le_(B.var("announce_num"), 2),
                B.ge_(B.var("conflicts"), 0), B.le_(B.var("conflicts"), 10),
                B.ge_(B.var("vlan_tci"), 0), B.le_(B.var("vlan_tci"), 65535),
            ), ["CTRL.AUTOIP"]),
        ],
    }


def build_sntp_client(B):
    reqs = {
        "CTRL.SNTP": {
            "source": "spec/stack/ctrl-autoip-sntp.md",
            "interpretation": "RFC 4330 SNTPv4 dual-stack UDP/123 time synchronization client",
        }
    }
    ntp_unix_offset = 2208988800
    c_port = 49123
    s_port = 123

    def build_ntp_udp(sip, dip, orig_e):
        ntp_req = B.b_concat(
            B.bytes_lit([0x23] + [0] * 39),
            B.pack32be(orig_e),
            B.bytes_lit([0, 0, 0, 0]),
        )
        return _udp_build_pkt(B, sip, dip, c_port, s_port, ntp_req)

    valid_v4 = B.and_(
        B.eq_(B.b_len(B.ev("src_ip")), 4),
        B.eq_(B.b_len(B.ev("server_ip")), 4),
        B.ge_(B.ev("orig_sec"), 0),
        B.le_(B.ev("orig_sec"), 0xFFFFFFFF),
    )
    valid_v6 = B.and_(
        B.eq_(B.b_len(B.ev("src_ip")), 16),
        B.eq_(B.b_len(B.ev("server_ip")), 16),
        B.ge_(B.ev("orig_sec"), 0),
        B.le_(B.ev("orig_sec"), 0xFFFFFFFF),
    )

    d = B.ev("data")
    b0 = B.u8(d, 0)
    strat = B.u8(d, 1)
    echo_orig = B.u32be_int(d, 24)
    tx_sec = B.u32be_int(d, 40)
    tx_frac = B.u32be_int(d, 44)
    valid_rx = B.and_(
        B.ge_(B.b_len(d), 48),
        B.lt_(b0, 192),
        B.eq_(B.u8_mod8(b0), 4),
        B.ge_(strat, 1),
        B.le_(strat, 15),
        B.ge_(tx_sec, ntp_unix_offset),
        B.ge_(tx_frac, 0),
        B.or_(B.eq_(B.var("orig_sec"), 0), B.eq_(echo_orig, B.var("orig_sec"))),
    )
    unix_e = B.sub_(tx_sec, ntp_unix_offset)

    return {
        "ir_version": "0.6",
        "semantics": "flat-efsm-atomic-ordered-v1",
        "protocol": "sntp-client",
        "scope": {"terminal_states": [], "excluded": ["Kiss-o'-Death backoff", "Multicast/Anycast NTP", "Authentication"]},
        "states": ["IDLE", "QUERYING", "SYNCED"],
        "initial_state": "IDLE",
        "requirements": reqs,
        "variables": {
            "src_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "server_ip": {"type": "bytes", "initial": [0, 0, 0, 0]},
            "orig_sec": {"type": "int", "initial": 0},
            "retries": {"type": "int", "initial": 0},
            "unix_sec": {"type": "int", "initial": 0},
            "ntp_frac": {"type": "int", "initial": 0},
            "stratum": {"type": "int", "initial": 0},
        },
        "events": {
            "sntp.query": {"origin": "application", "fields": {"src_ip": "bytes", "server_ip": "bytes", "orig_sec": "int"}},
            "sntp.rx": {"origin": "network", "fields": {"data": "bytes"}},
            "sntp.tmr": {"origin": "timer", "fields": {}},
        },
        "messages": {
            "tx_ip": {"fields": {"src_ip": "bytes", "dst_ip": "bytes", "proto": "int", "payload": "bytes"}},
            "sntp_synced": {"fields": {"unix_sec": "int", "ntp_frac": "int", "stratum": "int"}},
            "sntp_failed": {"fields": {}},
        },
        "timers": {"retry_timer": {"event": "sntp.tmr"}},
        "transitions": [
            *[B.rule(f"SNTP.QUERY_V4_{st}", st, "QUERYING", "sntp.query", valid_v4,
                     [B.act_cancel("retry_timer"),
                      B.act_set("src_ip", B.ev("src_ip")),
                      B.act_set("server_ip", B.ev("server_ip")),
                      B.act_set("orig_sec", B.ev("orig_sec")),
                      B.act_set("retries", 0),
                      B.act_arm("retry_timer", 1000),
                      B.act_emit("tx_ip", src_ip=B.ev("src_ip"), dst_ip=B.ev("server_ip"), proto=17,
                                 payload=build_ntp_udp(B.ev("src_ip"), B.ev("server_ip"), B.ev("orig_sec")))],
                     ["CTRL.SNTP"])
              for st in ("IDLE", "QUERYING", "SYNCED")],
            *[B.rule(f"SNTP.QUERY_V6_{st}", st, "QUERYING", "sntp.query", valid_v6,
                     [B.act_cancel("retry_timer"),
                      B.act_set("src_ip", B.ev("src_ip")),
                      B.act_set("server_ip", B.ev("server_ip")),
                      B.act_set("orig_sec", B.ev("orig_sec")),
                      B.act_set("retries", 0),
                      B.act_arm("retry_timer", 1000),
                      B.act_emit("tx_ip", src_ip=B.ev("src_ip"), dst_ip=B.ev("server_ip"), proto=17,
                                 payload=build_ntp_udp(B.ev("src_ip"), B.ev("server_ip"), B.ev("orig_sec")))],
                     ["CTRL.SNTP"])
              for st in ("IDLE", "QUERYING", "SYNCED")],
            *[B.rule(f"SNTP.QUERY_BAD_{st}", st, st, "sntp.query",
                     B.and_(B.not_(valid_v4), B.not_(valid_v6)), [], ["CTRL.SNTP"])
              for st in ("IDLE", "QUERYING", "SYNCED")],

            B.rule("SNTP.RX_SYNC", "QUERYING", "SYNCED", "sntp.rx", valid_rx,
                   [B.act_cancel("retry_timer"),
                    B.act_set("unix_sec", unix_e),
                    B.act_set("ntp_frac", tx_frac),
                    B.act_set("stratum", strat),
                    B.act_emit("sntp_synced", unix_sec=unix_e, ntp_frac=tx_frac, stratum=strat)],
                   ["CTRL.SNTP"]),
            B.rule("SNTP.RX_IGNORE", "QUERYING", "QUERYING", "sntp.rx", B.not_(valid_rx), [], ["CTRL.SNTP"]),
            *[B.rule(f"SNTP.RX_NOOP_{st}", st, st, "sntp.rx", True, [], ["CTRL.SNTP"])
              for st in ("IDLE", "SYNCED")],

            B.rule("SNTP.RETRY", "QUERYING", "QUERYING", "sntp.tmr",
                   B.lt_(B.var("retries"), 3),
                   [B.act_set("retries", B.add_(B.var("retries"), 1)),
                    B.act_arm("retry_timer", 1000),
                    B.act_emit("tx_ip", src_ip=B.var("src_ip"), dst_ip=B.var("server_ip"), proto=17,
                               payload=build_ntp_udp(B.var("src_ip"), B.var("server_ip"), B.var("orig_sec")))],
                   ["CTRL.SNTP"]),
            B.rule("SNTP.TIMEOUT", "QUERYING", "IDLE", "sntp.tmr",
                   B.ge_(B.var("retries"), 3),
                   [B.act_emit("sntp_failed")],
                   ["CTRL.SNTP"]),
            *[B.rule(f"SNTP.TMR_NOOP_{st}", st, st, "sntp.tmr", True, [], ["CTRL.SNTP"])
              for st in ("IDLE", "SYNCED")],
        ],
        "invariants": [
            B.inv("SNTP.LENS", B.and_(
                B.ge_(B.b_len(B.var("src_ip")), 4), B.le_(B.b_len(B.var("src_ip")), 16),
                B.ge_(B.b_len(B.var("server_ip")), 4), B.le_(B.b_len(B.var("server_ip")), 16),
            ), ["CTRL.SNTP"]),
            B.inv("SNTP.BOUNDS", B.and_(
                B.ge_(B.var("orig_sec"), 0), B.le_(B.var("orig_sec"), 0xFFFFFFFF),
                B.ge_(B.var("retries"), 0), B.le_(B.var("retries"), 3),
                B.ge_(B.var("unix_sec"), 0),
                B.ge_(B.var("ntp_frac"), 0),
                B.ge_(B.var("stratum"), 0), B.le_(B.var("stratum"), 15),
            ), ["CTRL.SNTP"]),
        ],
    }


def build_system_recipe():
    eth_bvars = {
        "local_ip": 4, "netmask": 4, "gateway": 4, "local_mac": 6, "dns_ip": 4, "_nh_ip": 4, "_nh_dst": 4,
        **{f"rt{k}_{f}": 4 for k in range(4) for f in ("net", "mask", "gw")},
        **{f"mc{k}_ip": 4 for k in range(4)},
    }
    return {
        "schema": "fsa-system-v1",
        "system_name": "tcpip_stack",
        "config_header": "tcpip_config.h",
        "bus_queue_cap": 32,
        "bus_byte_cap": 8192,
        "bus_pool_bytes": 28672,
        "modules": {
            "sys_port": {"model": "arch/sys_port.json", "prefix": "fsa_sys_port", "capacity": 1, "byte_cap": 64, "arena_cap": 1024},
            "frame_pool": {"model": "arch/frame_pool.json", "prefix": "fsa_frame_pool", "capacity": 1, "byte_cap": 64, "arena_cap": 1024},
            "stack_actor": {"model": "arch/stack_actor.json", "prefix": "fsa_stack_actor", "capacity": 1, "byte_cap": 64, "arena_cap": 1024},
            "eth_ipv4_icmp": {
                "model": "stack/eth_ipv4_icmp.json", "prefix": "fsa_eth_ip", "capacity": 1,
                "byte_cap": 6600, "arena_cap": 24576,
                "byte_var_caps": eth_bvars,
            },
            "arp_neighbor": {
                "model": "stack/arp_neighbor.json", "prefix": "fsa_arp", "capacity": 16,
                "byte_cap": 1536, "arena_cap": 4096, "free_state": "FREE",
                "byte_var_caps": {"ip": 4, "mac": 6, "src_ip": 4, "src_mac": 6, "pending_pkt": 1500},
            },
            "ipv4_reass": {
                "model": "stack/ipv4_reass.json", "prefix": "fsa_reass", "capacity": 2,
                "optional": True,
                "byte_cap": 6600, "arena_cap": 24576, "free_state": "IDLE",
                "byte_var_caps": {"src_ip": 4, "dst_ip": 4, "hdr": 60, "buf": 6528, "s0": 1500, "s1": 1500, "s2": 1500},
            },
            "ipv6_icmpv6": {
                "model": "stack/ipv6_icmpv6.json", "prefix": "fsa_ip6", "capacity": 1,
                "optional": True,
                "byte_cap": 6600, "arena_cap": 24576,
                "byte_var_caps": {
                    "local_mac": 6, "ll_ip": 16, "gua_ip": 16, "gua_prefix": 16,
                    "gua2_ip": 16, "gua2_prefix": 16,
                    "gateway6": 16, "dns_ip6": 16, "mcast6_0": 16, "mcast6_1": 16,
                    "rt0_net": 16, "rt0_gw": 16, "rt1_net": 16, "rt1_gw": 16,
                    "pmtu0_dst": 16, "pmtu1_dst": 16, "pmtu2_dst": 16, "pmtu3_dst": 16,
                    "_dad_tgt": 16, "_ra_sllao": 6, "_ra_pio": 16, "_ra_rdnss": 16, "_nh_dst": 16, "_tx_src": 16,
                },
            },
            "mldv2_host": {
                "model": "stack/mldv2_host.json", "prefix": "fsa_mldv2", "capacity": 2,
                "optional": True,
                "byte_cap": 64, "arena_cap": 2048, "free_state": "NON_MEMBER",
                "byte_var_caps": {"group_ip": 16, "local_ip": 16},
            },
            "dhcpv6_client": {
                "model": "stack/dhcpv6_client.json", "prefix": "fsa_dhcp6", "capacity": 1,
                "optional": True,
                "byte_cap": 512, "arena_cap": 4096,
                "byte_var_caps": {"client_mac": 6, "ll_ip": 16, "server_duid": 32, "ia_ip": 16, "dns_ip": 16},
            },
            "ndp_neighbor": {
                "model": "stack/ndp_neighbor.json", "prefix": "fsa_ndp", "capacity": 8,
                "optional": True,
                "byte_cap": 1536, "arena_cap": 4096, "free_state": "FREE",
                "byte_var_caps": {"ip": 16, "mac": 6, "src_ip": 16, "src_mac": 6, "pending_pkt": 1500},
            },
            "ipv6_reass": {
                "model": "stack/ipv6_reass.json", "prefix": "fsa_reass6", "capacity": 2,
                "optional": True,
                "byte_cap": 6600, "arena_cap": 24576, "free_state": "IDLE",
                "byte_var_caps": {"src_ip": 16, "dst_ip": 16, "hdr": 40, "buf": 6528, "s0": 1500, "s1": 1500, "s2": 1500},
            },
            "udp_endpoint": {
                "model": "stack/udp_endpoint.json", "prefix": "fsa_udp", "capacity": 16,
                "byte_cap": 6600, "arena_cap": 8192, "free_state": "UNBOUND",
                "byte_var_caps": {"local_ip": 16, "remote_ip": 16},
            },
            "tcp_connection": {
                "model": "stack/tcp_connection.json", "prefix": "fsa_tcp", "capacity": 12,
                "byte_cap": 32768, "arena_cap": 40960, "free_state": "CLOSED",
                "byte_var_caps": {
                    "local_ip": 16, "remote_ip": 16, "snd_buf": 8192,
                    "ooo_buf": 1460, "ooo2_buf": 1460, "ooo3_buf": 1460, "ooo4_buf": 1460,
                },
            },
            "dhcpv4_client": {
                "model": "stack/dhcpv4_client.json", "prefix": "fsa_dhcp", "capacity": 1,
                "optional": True,
                "byte_cap": 600, "arena_cap": 4096,
                "byte_var_caps": {
                    "client_mac": 6, "offered_ip": 4, "server_ip": 4,
                    "netmask": 4, "gateway": 4, "dns_ip": 4,
                    "_t_mask": 4, "_t_gw": 4, "_t_dns": 4, "_t_srv": 4,
                },
            },
            "dns_resolver": {
                "model": "stack/dns_resolver.json", "prefix": "fsa_dns", "capacity": 4,
                "optional": True,
                "byte_cap": 1536, "arena_cap": 8192, "free_state": "IDLE",
                "byte_var_caps": {"src_ip": 16, "server_ip": 16, "qname_wire": 256, "resolved_ip": 256, "_rr_ip": 256},
            },
            "igmpv2_host": {
                "model": "stack/igmpv2_host.json", "prefix": "fsa_igmp", "capacity": 4,
                "optional": True,
                "byte_cap": 64, "arena_cap": 2048, "free_state": "NON_MEMBER",
                "byte_var_caps": {"group_ip": 4, "local_ip": 4},
            },
            "autoip_client": {
                "model": "stack/autoip_client.json", "prefix": "fsa_autoip", "capacity": 1,
                "optional": True,
                "byte_cap": 64, "arena_cap": 2048,
                "byte_var_caps": {"local_mac": 6, "cand_ip": 4},
            },
            "sntp_client": {
                "model": "stack/sntp_client.json", "prefix": "fsa_sntp", "capacity": 1,
                "optional": True,
                "byte_cap": 128, "arena_cap": 2048,
                "byte_var_caps": {"src_ip": 16, "server_ip": 16},
            },
        },
        "architecture_hooks": {
            "port": "sys_port",
            "port_start_ev": "port.start",
            "port_stop_ev": "port.stop",
            "actor": "stack_actor",
            "actor_start_ev": "actor.start",
            "actor_stop_ev": "actor.stop",
            "actor_post_rx_ev": "actor.post_rx",
            "actor_post_api_ev": "actor.post_api",
            "actor_dispatch_ev": "actor.dispatch",
            "actor_complete_ev": "actor.complete",
        },
        "host_outputs": [
            "WIRE_TX",
            "TCP_ACCEPTED",
            "TCP_CONNECTED",
            "TCP_RX_DATA",
            "TCP_PEER_EOF",
            "TCP_CLOSED",
            "UDP_RX",
            "DHCP_BOUND",
            "DHCP_EXPIRED",
            "DNS_RESOLVED",
            "DNS_TRUNCATED",
            "DNS_FAILED",
            "IPV6_SLAAC_BOUND",
            "DHCP6_BOUND",
            "AUTOIP_BOUND",
            "AUTOIP_STOPPED",
            "SNTP_SYNCED",
            "SNTP_FAILED",
            "RAW4_RX",
            "RAW6_RX",
        ],
        "routes": {
            "eth_ipv4_icmp.wire_tx": {"kind": "host_out", "out_id": "WIRE_TX"},
            "eth_ipv4_icmp.ipv6_rx": {
                "kind": "singleton",
                "target": "ipv6_icmpv6",
                "event": "net.rx_v6",
                "args": [{"from_field": "frame"}],
            },
            "arp_neighbor.wire_tx": {"kind": "host_out", "out_id": "WIRE_TX"},
            "ipv6_icmpv6.wire_tx": {"kind": "host_out", "out_id": "WIRE_TX"},
            "ndp_neighbor.wire_tx": {"kind": "host_out", "out_id": "WIRE_TX"},
            "ipv6_icmpv6.slaac_bound": {"kind": "host_out", "out_id": "IPV6_SLAAC_BOUND"},
            "ipv6_icmpv6.ndp_learn": {
                "kind": "upsert",
                "target": "ndp_neighbor",
                "match_vars": [{"var": "ip", "from_field": "ip"}],
                "event": "ndp.learn",
                "args": [{"from_field": "ip"}, {"from_field": "mac"}, {"from_field": "solicited"}],
            },
            "ipv6_icmpv6.ndp_resolve_tx": {
                "kind": "upsert",
                "target": "ndp_neighbor",
                "match_vars": [{"var": "ip", "from_field": "ip"}],
                "event": "ndp.resolve_tx",
                "args": [
                    {"from_field": "ip"},
                    {"from_field": "src_mac"},
                    {"from_field": "src_ip"},
                    {"from_field": "pkt"},
                    {"from_field": "vlan_tci"},
                ],
            },
            "ipv6_icmpv6.frag6_in": {
                "kind": "upsert",
                "target": "ipv6_reass",
                "match_vars": [
                    {"var": "src_ip", "from_field": "src_ip"},
                    {"var": "dst_ip", "from_field": "dst_ip"},
                    {"var": "frag_id", "from_field": "frag_id"},
                    {"var": "next_hdr", "from_field": "next_hdr"},
                ],
                "event": "reass6.frag",
                "args": [
                    {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                    {"from_field": "frag_id"}, {"from_field": "next_hdr"},
                    {"from_field": "frag_off"}, {"from_field": "mf"},
                    {"from_field": "hdr"}, {"from_field": "payload"},
                ],
            },
            "ipv6_reass.reassembled": {
                "kind": "singleton",
                "target": "ipv6_icmpv6",
                "event": "l3.reassembled6",
                "args": [
                    {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                    {"from_field": "next_hdr"}, {"from_field": "payload"},
                    {"from_field": "orig_hdr"},
                ],
            },
            "ipv6_reass.reass6_tmo": {
                "kind": "singleton",
                "target": "ipv6_icmpv6",
                "event": "l3.send_icmp6_tmo",
                "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "orig_prefix"}],
            },
            "ipv6_reass.reass6_check": {
                "kind": "lookup_chain",
                "attempts": [
                    {
                        "kind": "match",
                        "target": "ipv6_reass",
                        "in_states": ["COLLECTING"],
                        "match_vars": [
                            {"var": "src_ip", "from_field": "src_ip"},
                            {"var": "dst_ip", "from_field": "dst_ip"},
                            {"var": "frag_id", "from_field": "frag_id"},
                            {"var": "next_hdr", "from_field": "next_hdr"},
                        ],
                        "event": "reass6.check",
                        "args": [],
                    },
                ],
            },
            "ipv6_icmpv6.ext_parsed": {
                "kind": "singleton",
                "target": "ipv6_icmpv6",
                "event": "l3.rx_ext_done",
                "args": [
                    {"from_field": "frame"}, {"from_field": "l4_off"},
                    {"from_field": "eff_nh"}, {"from_field": "err_kind"}, {"from_field": "err_ptr"},
                ],
            },
            "ipv6_icmpv6.ra_parsed": {
                "kind": "singleton",
                "target": "ipv6_icmpv6",
                "event": "l3.rx_ra_done",
                "args": [{"from_field": "m_flag"}, {"from_field": "o_flag"}],
            },
            "ipv6_icmpv6.mld_query_rx": {
                "kind": "lookup_chain",
                "attempts": [
                    {
                        "kind": "match",
                        "target": "mldv2_host",
                        "in_states": ["IDLE_MEMBER", "DELAYING_MEMBER"],
                        "when_field_eq": [{"field": "is_general", "bool": False}],
                        "match_vars": [{"var": "group_ip", "from_field": "group_ip"}],
                        "event": "mld.rx_query",
                        "args": [{"from_field": "max_resp_ms"}, {"from_field": "group_ip"}],
                    },
                    {
                        "kind": "match",
                        "target": "mldv2_host",
                        "in_states": ["IDLE_MEMBER"],
                        "when_field_eq": [{"field": "is_general", "bool": True}],
                        "match_vars": [],
                        "event": "mld.rx_query",
                        "args": [{"from_field": "max_resp_ms"}, {"from_field": "group_ip"}],
                    },
                ],
            },
            "mldv2_host.tx_mldv2": {
                "kind": "singleton",
                "target": "ipv6_icmpv6",
                "event": "l3.tx_mldv2",
                "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "payload"}],
            },
            "mldv2_host.mcast6_sync": {
                "kind": "singleton",
                "target": "ipv6_icmpv6",
                "event": "cfg.mcast6_set",
                "args": [{"from_field": "slot"}, {"from_field": "active"}, {"from_field": "group_ip"}],
            },
            "ipv6_icmpv6.ra_dhcp6_trigger": {
                "kind": "singleton",
                "target": "dhcpv6_client",
                "event": "dhcp6.start",
                "args": [{"from_field": "mac"}, {"from_field": "ll_ip"}, {"from_field": "mode"}, {"from_field": "xid"}],
            },
            "dhcpv6_client.tx_ip6": {
                "kind": "singleton",
                "target": "ipv6_icmpv6",
                "event": "l3.tx_ip6",
                "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
            },
            "dhcpv6_client.lease6_assigned": [
                {
                    "kind": "singleton",
                    "target": "ipv6_icmpv6",
                    "event": "cfg.dhcp6_lease",
                    "args": [
                        {"from_field": "gua_ip"}, {"from_field": "dns_ip"},
                        {"from_field": "pref_lt"}, {"from_field": "valid_lt"}, {"from_field": "stateful"},
                    ],
                },
                {"kind": "host_out", "out_id": "DHCP6_BOUND"},
            ],
            "dhcpv6_client.lease6_released": {
                "kind": "singleton",
                "target": "ipv6_icmpv6",
                "event": "cfg.dhcp6_release",
                "args": [],
            },
            "eth_ipv4_icmp.eth_rx_clean": {
                "kind": "singleton",
                "target": "eth_ipv4_icmp",
                "event": "net.rx_untagged",
                "args": [{"from_field": "frame"}],
            },
            "eth_ipv4_icmp.arp_learn": {
                "kind": "upsert",
                "target": "arp_neighbor",
                "match_vars": [{"var": "ip", "from_field": "ip"}],
                "event": "arp.learn",
                "args": [{"from_field": "ip"}, {"from_field": "mac"}],
            },
            "eth_ipv4_icmp.arp_send": {
                "kind": "upsert",
                "target": "arp_neighbor",
                "match_vars": [{"var": "ip", "from_field": "ip"}],
                "event": "arp.resolve_tx",
                "args": [
                    {"from_field": "ip"},
                    {"from_field": "src_mac"},
                    {"from_field": "src_ip"},
                    {"from_field": "pkt"},
                    {"from_field": "vlan_tci"},
                ],
            },
            "eth_ipv4_icmp.arp_obs": {
                "kind": "singleton",
                "target": "autoip_client",
                "event": "autoip.arp_rx",
                "args": [
                    {"from_field": "op"},
                    {"from_field": "spa"},
                    {"from_field": "tpa"},
                    {"from_field": "sha"},
                ],
            },
            "eth_ipv4_icmp.raw_rx": {"kind": "host_out", "out_id": "RAW4_RX"},
            "ipv6_icmpv6.raw6_rx": {"kind": "host_out", "out_id": "RAW6_RX"},
            "eth_ipv4_icmp.frag_in": {
                "kind": "upsert",
                "target": "ipv4_reass",
                "match_vars": [
                    {"var": "src_ip", "from_field": "src_ip"},
                    {"var": "dst_ip", "from_field": "dst_ip"},
                    {"var": "ip_id", "from_field": "ip_id"},
                    {"var": "proto", "from_field": "proto"},
                ],
                "event": "reass.frag",
                "args": [
                    {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                    {"from_field": "ip_id"}, {"from_field": "proto"},
                    {"from_field": "frag_off"}, {"from_field": "mf"},
                    {"from_field": "hdr"}, {"from_field": "payload"},
                ],
            },
            "ipv4_reass.reassembled": {
                "kind": "singleton",
                "target": "eth_ipv4_icmp",
                "event": "l3.reassembled",
                "args": [
                    {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                    {"from_field": "proto"}, {"from_field": "payload"},
                    {"from_field": "orig_hdr"},
                ],
            },
            "ipv4_reass.reass_tmo": {
                "kind": "singleton",
                "target": "eth_ipv4_icmp",
                "event": "l3.send_icmp_tmo",
                "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "orig_prefix"}],
            },
            "ipv4_reass.reass_check": {
                "kind": "lookup_chain",
                "attempts": [
                    {
                        "kind": "match",
                        "target": "ipv4_reass",
                        "in_states": ["COLLECTING"],
                        "match_vars": [
                            {"var": "src_ip", "from_field": "src_ip"},
                            {"var": "dst_ip", "from_field": "dst_ip"},
                            {"var": "ip_id", "from_field": "ip_id"},
                            {"var": "proto", "from_field": "proto"},
                        ],
                        "event": "reass.check",
                        "args": [],
                    },
                ],
            },
            "eth_ipv4_icmp.udp_rx": {
                "kind": "lookup_chain",
                "attempts": [
                    {
                        "kind": "match",
                        "target": "udp_endpoint",
                        "in_states": ["CONNECTED"],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "remote_port", "from_field": "src_port"},
                            {"var": "remote_ip", "from_field": "src_ip"},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_empty_or_zero": True},
                        ],
                        "event": "udp.rx",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "data"},
                        ],
                    },
                    {
                        "kind": "match",
                        "target": "udp_endpoint",
                        "in_states": ["BOUND"],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_empty_or_zero": True},
                        ],
                        "event": "udp.rx",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "data"},
                        ],
                    },
                    {
                        "kind": "match",
                        "target": "udp_endpoint",
                        "in_states": ["BOUND"],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "v6only", "int": 0},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_zero_any_len": True},
                        ],
                        "event": "udp.rx",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "data"},
                        ],
                    },
                    {
                        "kind": "match",
                        "target": "dhcpv4_client",
                        "in_states": ["SELECTING", "REQUESTING", "RENEWING", "REBINDING"],
                        "when_field_eq": [{"field": "dst_port", "int": 68}],
                        "match_vars": [],
                        "event": "dhcp.rx",
                        "args": [{"from_field": "src_ip"}, {"from_field": "data"}],
                    },
                    {
                        "kind": "match",
                        "target": "dns_resolver",
                        "in_states": ["QUERYING"],
                        "when_field_eq": [{"field": "src_port", "int": 53}],
                        "match_vars": [],
                        "event": "dns.rx",
                        "args": [{"from_field": "data"}],
                    },
                    {
                        "kind": "match",
                        "target": "sntp_client",
                        "in_states": ["QUERYING"],
                        "when_field_eq": [{"field": "src_port", "int": 123}, {"field": "dst_port", "int": 49123}],
                        "match_vars": [],
                        "event": "sntp.rx",
                        "args": [{"from_field": "data"}],
                    },
                ],
                "on_miss": {
                    "kind": "singleton",
                    "target": "eth_ipv4_icmp",
                    "event": "l3.send_icmp_unreach",
                    "args": [
                        {"from_field": "src_ip"},
                        {"from_field": "dst_ip"},
                        {"from_field": "orig_prefix"},
                    ],
                },
            },
            "eth_ipv4_icmp.igmp_rx": {
                "kind": "lookup_chain",
                "attempts": [
                    {
                        "kind": "match",
                        "target": "igmpv2_host",
                        "in_states": ["IDLE_MEMBER", "DELAYING_MEMBER"],
                        "match_vars": [{"var": "group_ip", "from_field": "group_ip"}],
                        "event": "igmp.rx",
                        "args": [{"from_field": "msg_type"}, {"from_field": "max_resp_ds"}, {"from_field": "group_ip"}],
                    },
                    {
                        "kind": "match",
                        "target": "igmpv2_host",
                        "in_states": ["IDLE_MEMBER"],
                        "when_field_eq": [{"field": "msg_type", "int": 17}],
                        "match_vars": [],
                        "event": "igmp.rx",
                        "args": [{"from_field": "msg_type"}, {"from_field": "max_resp_ds"}, {"from_field": "group_ip"}],
                    },
                ],
            },
            "igmpv2_host.tx_ip": {
                "kind": "singleton",
                "target": "eth_ipv4_icmp",
                "event": "l3.tx_ip",
                "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
            },
            "igmpv2_host.mcast_sync": {
                "kind": "singleton",
                "target": "eth_ipv4_icmp",
                "event": "cfg.mcast_set",
                "args": [{"from_field": "slot"}, {"from_field": "active"}, {"from_field": "group_ip"}],
            },
            "eth_ipv4_icmp.tcp_rx": {
                "kind": "lookup_chain",
                "attempts": [
                    {
                        "kind": "match",
                        "target": "tcp_connection",
                        "not_in_states": ["CLOSED", "LISTEN"],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "remote_port", "from_field": "src_port"},
                            {"var": "remote_ip", "from_field": "src_ip"},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_empty_or_zero": True},
                        ],
                        "event": "net.seg",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "seq"}, {"from_field": "ack"},
                            {"from_field": "is_fin"}, {"from_field": "is_syn"},
                            {"from_field": "is_rst"}, {"from_field": "is_psh"}, {"from_field": "is_ack"},
                            {"from_field": "wnd"}, {"from_field": "mss"},
                            {"from_field": "ws"}, {"from_field": "sack_ok"},
                            {"from_field": "has_sack"}, {"from_field": "sack_cnt"},
                            {"from_field": "sack_l"}, {"from_field": "sack_r"},
                            {"from_field": "sack2_l"}, {"from_field": "sack2_r"},
                            {"from_field": "sack3_l"}, {"from_field": "sack3_r"},
                            {"from_field": "has_ts"}, {"from_field": "ts_val"}, {"from_field": "ts_ecr"},
                            {"from_field": "data"},
                        ],
                    },
                    {
                        "kind": "fork_from_match",
                        "target": "tcp_connection",
                        "in_states": ["LISTEN"],
                        "when_field_eq": [
                            {"field": "is_syn", "bool": True},
                            {"field": "is_ack", "bool": False},
                            {"field": "is_rst", "bool": False},
                        ],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_empty_or_zero": True},
                        ],
                        "copy_vars": [
                            "local_ip", "local_port", "nodelay", "v6only", "listen_backlog",
                            "ka_enabled", "ka_idle_ms", "ka_intvl_ms", "ka_probes",
                            "cfg_rcv_wnd_max", "cfg_snd_buf_max", "cfg_delack_ms",
                        ],
                        "parent_slot_var": "parent_slot",
                        "backlog_var": "listen_backlog",
                        "backlog_states": ["SYN_RCVD"],
                        "event": "net.listen_syn",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "seq"}, {"from_field": "ack"},
                            {"from_field": "is_fin"}, {"from_field": "is_syn"},
                            {"from_field": "is_rst"}, {"from_field": "is_psh"}, {"from_field": "is_ack"},
                            {"from_field": "wnd"}, {"from_field": "mss"},
                            {"from_field": "ws"}, {"from_field": "sack_ok"},
                            {"from_field": "has_sack"}, {"from_field": "sack_cnt"},
                            {"from_field": "sack_l"}, {"from_field": "sack_r"},
                            {"from_field": "sack2_l"}, {"from_field": "sack2_r"},
                            {"from_field": "sack3_l"}, {"from_field": "sack3_r"},
                            {"from_field": "has_ts"}, {"from_field": "ts_val"}, {"from_field": "ts_ecr"},
                            {"from_field": "data"},
                        ],
                    },
                    {
                        "kind": "fork_from_match",
                        "target": "tcp_connection",
                        "in_states": ["LISTEN"],
                        "when_field_eq": [
                            {"field": "is_syn", "bool": True},
                            {"field": "is_ack", "bool": False},
                            {"field": "is_rst", "bool": False},
                        ],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "v6only", "int": 0},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_zero_any_len": True},
                        ],
                        "copy_vars": [
                            "local_ip", "local_port", "nodelay", "v6only", "listen_backlog",
                            "ka_enabled", "ka_idle_ms", "ka_intvl_ms", "ka_probes",
                            "cfg_rcv_wnd_max", "cfg_snd_buf_max", "cfg_delack_ms",
                        ],
                        "parent_slot_var": "parent_slot",
                        "backlog_var": "listen_backlog",
                        "backlog_states": ["SYN_RCVD"],
                        "event": "net.listen_syn",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "seq"}, {"from_field": "ack"},
                            {"from_field": "is_fin"}, {"from_field": "is_syn"},
                            {"from_field": "is_rst"}, {"from_field": "is_psh"}, {"from_field": "is_ack"},
                            {"from_field": "wnd"}, {"from_field": "mss"},
                            {"from_field": "ws"}, {"from_field": "sack_ok"},
                            {"from_field": "has_sack"}, {"from_field": "sack_cnt"},
                            {"from_field": "sack_l"}, {"from_field": "sack_r"},
                            {"from_field": "sack2_l"}, {"from_field": "sack2_r"},
                            {"from_field": "sack3_l"}, {"from_field": "sack3_r"},
                            {"from_field": "has_ts"}, {"from_field": "ts_val"}, {"from_field": "ts_ecr"},
                            {"from_field": "data"},
                        ],
                    },
                ],
                "on_miss": {
                    "kind": "singleton",
                    "target": "eth_ipv4_icmp",
                    "when_field_eq": [{"field": "is_rst", "bool": False}],
                    "event": "l3.send_tcp_rst",
                    "args": [
                        {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                        {"from_field": "src_port"}, {"from_field": "dst_port"},
                        {"from_field": "seq"}, {"from_field": "ack"},
                        {"from_field": "is_ack"}, {"int": 1},
                    ],
                },
            },
            "ipv6_icmpv6.udp_rx": {
                "kind": "lookup_chain",
                "attempts": [
                    {
                        "kind": "match",
                        "target": "udp_endpoint",
                        "in_states": ["CONNECTED"],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "remote_port", "from_field": "src_port"},
                            {"var": "remote_ip", "from_field": "src_ip"},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_empty_or_zero": True},
                        ],
                        "event": "udp.rx",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "data"},
                        ],
                    },
                    {
                        "kind": "match",
                        "target": "udp_endpoint",
                        "in_states": ["BOUND"],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_empty_or_zero": True},
                        ],
                        "event": "udp.rx",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "data"},
                        ],
                    },
                    {
                        "kind": "match",
                        "target": "udp_endpoint",
                        "in_states": ["BOUND"],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "v6only", "int": 0},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_zero_any_len": True},
                        ],
                        "event": "udp.rx",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "data"},
                        ],
                    },
                    {
                        "kind": "match",
                        "target": "dns_resolver",
                        "in_states": ["QUERYING"],
                        "when_field_eq": [{"field": "src_port", "int": 53}],
                        "match_vars": [],
                        "event": "dns.rx",
                        "args": [{"from_field": "data"}],
                    },
                    {
                        "kind": "match",
                        "target": "dhcpv6_client",
                        "in_states": ["INFO_REQ", "SOLICITING", "REQUESTING", "RENEWING", "REBINDING"],
                        "when_field_eq": [{"field": "dst_port", "int": 546}],
                        "match_vars": [],
                        "event": "dhcp6.rx",
                        "args": [{"from_field": "src_ip"}, {"from_field": "data"}],
                    },
                    {
                        "kind": "match",
                        "target": "sntp_client",
                        "in_states": ["QUERYING"],
                        "when_field_eq": [{"field": "src_port", "int": 123}, {"field": "dst_port", "int": 49123}],
                        "match_vars": [],
                        "event": "sntp.rx",
                        "args": [{"from_field": "data"}],
                    },
                ],
                "on_miss": {
                    "kind": "singleton",
                    "target": "ipv6_icmpv6",
                    "event": "l3.send_icmp6_unreach",
                    "args": [
                        {"from_field": "src_ip"},
                        {"from_field": "dst_ip"},
                        {"from_field": "orig_prefix"},
                    ],
                },
            },
            "ipv6_icmpv6.tcp_rx": {
                "kind": "lookup_chain",
                "attempts": [
                    {
                        "kind": "match",
                        "target": "tcp_connection",
                        "not_in_states": ["CLOSED", "LISTEN"],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "remote_port", "from_field": "src_port"},
                            {"var": "remote_ip", "from_field": "src_ip"},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_empty_or_zero": True},
                        ],
                        "event": "net.seg",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "seq"}, {"from_field": "ack"},
                            {"from_field": "is_fin"}, {"from_field": "is_syn"},
                            {"from_field": "is_rst"}, {"from_field": "is_psh"}, {"from_field": "is_ack"},
                            {"from_field": "wnd"}, {"from_field": "mss"},
                            {"from_field": "ws"}, {"from_field": "sack_ok"},
                            {"from_field": "has_sack"}, {"from_field": "sack_cnt"},
                            {"from_field": "sack_l"}, {"from_field": "sack_r"},
                            {"from_field": "sack2_l"}, {"from_field": "sack2_r"},
                            {"from_field": "sack3_l"}, {"from_field": "sack3_r"},
                            {"from_field": "has_ts"}, {"from_field": "ts_val"}, {"from_field": "ts_ecr"},
                            {"from_field": "data"},
                        ],
                    },
                    {
                        "kind": "fork_from_match",
                        "target": "tcp_connection",
                        "in_states": ["LISTEN"],
                        "when_field_eq": [
                            {"field": "is_syn", "bool": True},
                            {"field": "is_ack", "bool": False},
                            {"field": "is_rst", "bool": False},
                        ],
                        "match_vars": [
                            {"var": "local_port", "from_field": "dst_port"},
                            {"var": "local_ip", "from_field": "dst_ip", "wildcard_empty_or_zero": True},
                        ],
                        "copy_vars": [
                            "local_ip", "local_port", "nodelay", "v6only", "listen_backlog",
                            "ka_enabled", "ka_idle_ms", "ka_intvl_ms", "ka_probes",
                            "cfg_rcv_wnd_max", "cfg_snd_buf_max", "cfg_delack_ms",
                        ],
                        "parent_slot_var": "parent_slot",
                        "backlog_var": "listen_backlog",
                        "backlog_states": ["SYN_RCVD"],
                        "event": "net.listen_syn",
                        "args": [
                            {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                            {"from_field": "src_port"}, {"from_field": "dst_port"},
                            {"from_field": "seq"}, {"from_field": "ack"},
                            {"from_field": "is_fin"}, {"from_field": "is_syn"},
                            {"from_field": "is_rst"}, {"from_field": "is_psh"}, {"from_field": "is_ack"},
                            {"from_field": "wnd"}, {"from_field": "mss"},
                            {"from_field": "ws"}, {"from_field": "sack_ok"},
                            {"from_field": "has_sack"}, {"from_field": "sack_cnt"},
                            {"from_field": "sack_l"}, {"from_field": "sack_r"},
                            {"from_field": "sack2_l"}, {"from_field": "sack2_r"},
                            {"from_field": "sack3_l"}, {"from_field": "sack3_r"},
                            {"from_field": "has_ts"}, {"from_field": "ts_val"}, {"from_field": "ts_ecr"},
                            {"from_field": "data"},
                        ],
                    },
                ],
                "on_miss": {
                    "kind": "singleton",
                    "target": "ipv6_icmpv6",
                    "when_field_eq": [{"field": "is_rst", "bool": False}],
                    "event": "l3.send_tcp6_rst",
                    "args": [
                        {"from_field": "src_ip"}, {"from_field": "dst_ip"},
                        {"from_field": "src_port"}, {"from_field": "dst_port"},
                        {"from_field": "seq"}, {"from_field": "ack"},
                        {"from_field": "is_ack"}, {"int": 1},
                    ],
                },
            },
            "udp_endpoint.tx_ip": [
                {
                    "kind": "singleton",
                    "target": "eth_ipv4_icmp",
                    "when_field_eq": [{"field": "dst_ip", "bytes_len": 4}],
                    "event": "l3.tx_ip",
                    "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
                },
                {
                    "kind": "singleton",
                    "target": "ipv6_icmpv6",
                    "when_field_eq": [{"field": "dst_ip", "bytes_len": 16}],
                    "event": "l3.tx_ip6",
                    "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
                },
            ],
            "tcp_connection.tx_ip": [
                {
                    "kind": "singleton",
                    "target": "eth_ipv4_icmp",
                    "when_field_eq": [{"field": "dst_ip", "bytes_len": 4}],
                    "event": "l3.tx_ip",
                    "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
                },
                {
                    "kind": "singleton",
                    "target": "ipv6_icmpv6",
                    "when_field_eq": [{"field": "dst_ip", "bytes_len": 16}],
                    "event": "l3.tx_ip6",
                    "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
                },
            ],
            "dhcpv4_client.tx_ip": {
                "kind": "singleton",
                "target": "eth_ipv4_icmp",
                "event": "l3.tx_ip",
                "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
            },
            "dns_resolver.tx_ip": [
                {
                    "kind": "singleton",
                    "target": "eth_ipv4_icmp",
                    "when_field_eq": [{"field": "dst_ip", "bytes_len": 4}],
                    "event": "l3.tx_ip",
                    "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
                },
                {
                    "kind": "singleton",
                    "target": "ipv6_icmpv6",
                    "when_field_eq": [{"field": "dst_ip", "bytes_len": 16}],
                    "event": "l3.tx_ip6",
                    "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
                },
            ],
            "dhcpv4_client.lease_assigned": [
                {
                    "kind": "singleton",
                    "target": "eth_ipv4_icmp",
                    "event": "cfg.set_ip",
                    "args": [{"from_field": "ip"}, {"from_field": "mask"}, {"from_field": "gw"}, {"from_field": "dns_ip"}],
                },
                {
                    "kind": "singleton",
                    "target": "autoip_client",
                    "event": "autoip.stop",
                    "args": [],
                },
                {"kind": "host_out", "out_id": "DHCP_BOUND"},
            ],
            "dhcpv4_client.lease_expired": [
                {
                    "kind": "singleton",
                    "target": "eth_ipv4_icmp",
                    "event": "cfg.set_ip",
                    "args": [{"from_field": "ip"}, {"from_field": "mask"}, {"from_field": "gw"}, {"from_field": "dns_ip"}],
                },
                {"kind": "host_out", "out_id": "DHCP_EXPIRED"},
            ],
            "dhcpv4_client.rx_parsed": {
                "kind": "singleton",
                "target": "dhcpv4_client",
                "event": "dhcp.rx_parsed",
                "args": [
                    {"from_field": "mtype"}, {"from_field": "yiaddr"}, {"from_field": "netmask"},
                    {"from_field": "gateway"}, {"from_field": "dns_ip"}, {"from_field": "lease_s"},
                    {"from_field": "server_ip"},
                ],
            },
            "dns_resolver.dns_parsed": {
                "kind": "lookup_chain",
                "attempts": [
                    {
                        "kind": "match",
                        "target": "dns_resolver",
                        "in_states": ["QUERYING"],
                        "match_vars": [{"var": "txid", "from_field": "txid"}],
                        "event": "dns.rx_parsed",
                        "args": [{"from_field": "raw_msg"}],
                    },
                ],
            },
            "udp_endpoint.app_rx": {"kind": "host_out", "out_id": "UDP_RX"},
            "tcp_connection.accepted": {"kind": "host_out", "out_id": "TCP_ACCEPTED"},
            "tcp_connection.connected": {"kind": "host_out", "out_id": "TCP_CONNECTED"},
            "tcp_connection.tcp_rx_data": {"kind": "host_out", "out_id": "TCP_RX_DATA"},
            "tcp_connection.peer_eof": {"kind": "host_out", "out_id": "TCP_PEER_EOF"},
            "tcp_connection.closed": {"kind": "host_out", "out_id": "TCP_CLOSED"},
            "dns_resolver.dns_resolved": {"kind": "host_out", "out_id": "DNS_RESOLVED"},
            "dns_resolver.dns_truncated": {"kind": "host_out", "out_id": "DNS_TRUNCATED"},
            "dns_resolver.dns_failed": {"kind": "host_out", "out_id": "DNS_FAILED"},
            "autoip_client.wire_tx": {"kind": "host_out", "out_id": "WIRE_TX"},
            "autoip_client.autoip_bound": [
                {
                    "kind": "singleton",
                    "target": "eth_ipv4_icmp",
                    "event": "cfg.set_ip",
                    "args": [{"from_field": "ip"}, {"from_field": "mask"}, {"from_field": "gw"}, {"from_field": "dns_ip"}],
                },
                {"kind": "host_out", "out_id": "AUTOIP_BOUND"},
            ],
            "autoip_client.autoip_relinquish": {
                "kind": "singleton",
                "target": "eth_ipv4_icmp",
                "event": "cfg.set_ip",
                "args": [{"from_field": "ip"}, {"from_field": "mask"}, {"from_field": "gw"}, {"from_field": "dns_ip"}],
            },
            "autoip_client.autoip_stopped": {"kind": "host_out", "out_id": "AUTOIP_STOPPED"},
            "sntp_client.tx_ip": [
                {
                    "kind": "singleton",
                    "target": "eth_ipv4_icmp",
                    "when_field_eq": [{"field": "dst_ip", "bytes_len": 4}],
                    "event": "l3.tx_ip",
                    "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
                },
                {
                    "kind": "singleton",
                    "target": "ipv6_icmpv6",
                    "when_field_eq": [{"field": "dst_ip", "bytes_len": 16}],
                    "event": "l3.tx_ip6",
                    "args": [{"from_field": "src_ip"}, {"from_field": "dst_ip"}, {"from_field": "proto"}, {"from_field": "payload"}],
                },
            ],
            "sntp_client.sntp_synced": {"kind": "host_out", "out_id": "SNTP_SYNCED"},
            "sntp_client.sntp_failed": {"kind": "host_out", "out_id": "SNTP_FAILED"},
        },
        "entrypoints": [
            {
                "name": "init_if",
                "target": "eth_ipv4_icmp",
                "slot_mode": "singleton",
                "event": "cfg.init_if",
                "params": [
                    {"name": "ip", "type": "bytes"},
                    {"name": "mask", "type": "bytes"},
                    {"name": "gw", "type": "bytes"},
                    {"name": "mac", "type": "bytes"},
                    {"name": "mtu", "type": "int"},
                ],
                "is_api": True,
            },
            {
                "name": "add_route",
                "target": "eth_ipv4_icmp",
                "slot_mode": "singleton",
                "event": "cfg.add_route",
                "params": [
                    {"name": "net", "type": "bytes"},
                    {"name": "mask", "type": "bytes"},
                    {"name": "gw", "type": "bytes"},
                    {"name": "plen", "type": "int"},
                ],
                "is_api": True,
            },
            {
                "name": "send_garp",
                "target": "eth_ipv4_icmp",
                "slot_mode": "singleton",
                "event": "cfg.send_garp",
                "params": [],
                "is_api": True,
            },
            {
                "name": "rx_frame",
                "target": "eth_ipv4_icmp",
                "slot_mode": "singleton",
                "event": "net.rx_frame",
                "params": [{"name": "frame", "type": "bytes"}],
                "is_rx": True,
            },
            {
                "name": "tx_ip",
                "target": "eth_ipv4_icmp",
                "slot_mode": "singleton",
                "event": "l3.tx_ip",
                "params": [
                    {"name": "src_ip", "type": "bytes"},
                    {"name": "dst_ip", "type": "bytes"},
                    {"name": "proto", "type": "int"},
                    {"name": "payload", "type": "bytes"},
                ],
                "is_api": True,
            },
            {
                "name": "init_if6",
                "target": "ipv6_icmpv6",
                "slot_mode": "singleton",
                "event": "cfg.init_if6",
                "params": [
                    {"name": "ip6", "type": "bytes"},
                    {"name": "plen", "type": "int"},
                    {"name": "gw6", "type": "bytes"},
                    {"name": "mac", "type": "bytes"},
                    {"name": "mtu", "type": "int"},
                ],
                "is_api": True,
            },
            {
                "name": "slaac_start",
                "target": "ipv6_icmpv6",
                "slot_mode": "singleton",
                "event": "cfg.slaac_start",
                "params": [{"name": "mac", "type": "bytes"}],
                "is_api": True,
            },
            {
                "name": "add_route6",
                "target": "ipv6_icmpv6",
                "slot_mode": "singleton",
                "event": "cfg.add_route6",
                "params": [
                    {"name": "net", "type": "bytes"},
                    {"name": "plen", "type": "int"},
                    {"name": "gw", "type": "bytes"},
                ],
                "is_api": True,
            },
            {
                "name": "mcast6_set",
                "target": "ipv6_icmpv6",
                "slot_mode": "singleton",
                "event": "cfg.mcast6_set",
                "params": [
                    {"name": "slot", "type": "int"},
                    {"name": "active", "type": "int"},
                    {"name": "group_ip", "type": "bytes"},
                ],
                "is_api": True,
            },
            {
                "name": "set_dns6",
                "target": "ipv6_icmpv6",
                "slot_mode": "singleton",
                "event": "cfg.set_dns6",
                "params": [{"name": "dns_ip", "type": "bytes"}],
                "is_api": True,
            },
            {
                "name": "tx_ip6",
                "target": "ipv6_icmpv6",
                "slot_mode": "singleton",
                "event": "l3.tx_ip6",
                "params": [
                    {"name": "src_ip", "type": "bytes"},
                    {"name": "dst_ip", "type": "bytes"},
                    {"name": "proto", "type": "int"},
                    {"name": "payload", "type": "bytes"},
                ],
                "is_api": True,
            },
            {
                "name": "udp_bind",
                "target": "udp_endpoint",
                "slot_mode": "slot_arg",
                "event": "app.bind",
                "params": [{"name": "local_ip", "type": "bytes"}, {"name": "local_port", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "udp_connect",
                "target": "udp_endpoint",
                "slot_mode": "slot_arg",
                "event": "app.connect",
                "params": [{"name": "remote_ip", "type": "bytes"}, {"name": "remote_port", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "udp_sendto",
                "target": "udp_endpoint",
                "slot_mode": "slot_arg",
                "event": "app.sendto",
                "params": [
                    {"name": "src_ip", "type": "bytes"},
                    {"name": "dst_ip", "type": "bytes"},
                    {"name": "dst_port", "type": "int"},
                    {"name": "data", "type": "bytes"},
                ],
                "is_api": True,
            },
            {
                "name": "udp_send",
                "target": "udp_endpoint",
                "slot_mode": "slot_arg",
                "event": "app.send",
                "params": [{"name": "src_ip", "type": "bytes"}, {"name": "data", "type": "bytes"}],
                "is_api": True,
            },
            {
                "name": "udp_close",
                "target": "udp_endpoint",
                "slot_mode": "slot_arg",
                "event": "app.close",
                "params": [],
                "is_api": True,
            },
            {
                "name": "udp_setopt",
                "target": "udp_endpoint",
                "slot_mode": "slot_arg",
                "event": "app.setopt",
                "params": [{"name": "opt_id", "type": "int"}, {"name": "opt_val", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "tcp_listen",
                "target": "tcp_connection",
                "slot_mode": "slot_arg",
                "event": "app.listen",
                "params": [{"name": "local_ip", "type": "bytes"}, {"name": "local_port", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "tcp_connect",
                "target": "tcp_connection",
                "slot_mode": "slot_arg",
                "event": "app.connect",
                "params": [
                    {"name": "local_ip", "type": "bytes"},
                    {"name": "local_port", "type": "int"},
                    {"name": "remote_ip", "type": "bytes"},
                    {"name": "remote_port", "type": "int"},
                    {"name": "iss", "type": "seq32"},
                ],
                "is_api": True,
            },
            {
                "name": "tcp_send",
                "target": "tcp_connection",
                "slot_mode": "slot_arg",
                "event": "app.send",
                "params": [{"name": "data", "type": "bytes"}],
                "is_api": True,
            },
            {
                "name": "tcp_pump",
                "target": "tcp_connection",
                "slot_mode": "slot_arg",
                "event": "app.pump",
                "params": [],
                "is_api": True,
            },
            {
                "name": "tcp_recved",
                "target": "tcp_connection",
                "slot_mode": "slot_arg",
                "event": "app.recved",
                "params": [{"name": "len", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "tcp_close",
                "target": "tcp_connection",
                "slot_mode": "slot_arg",
                "event": "app.close",
                "params": [],
                "is_api": True,
            },
            {
                "name": "tcp_abort",
                "target": "tcp_connection",
                "slot_mode": "slot_arg",
                "event": "app.abort",
                "params": [],
                "is_api": True,
            },
            {
                "name": "tcp_setopt",
                "target": "tcp_connection",
                "slot_mode": "slot_arg",
                "event": "app.setopt",
                "params": [{"name": "opt_id", "type": "int"}, {"name": "opt_val", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "dhcp_start",
                "target": "dhcpv4_client",
                "slot_mode": "singleton",
                "event": "dhcp.start",
                "params": [{"name": "mac", "type": "bytes"}, {"name": "xid", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "dhcp_release",
                "target": "dhcpv4_client",
                "slot_mode": "singleton",
                "event": "dhcp.release",
                "params": [],
                "is_api": True,
            },
            {
                "name": "dhcp_decline",
                "target": "dhcpv4_client",
                "slot_mode": "singleton",
                "event": "dhcp.decline",
                "params": [],
                "is_api": True,
            },
            {
                "name": "dns_resolve",
                "target": "dns_resolver",
                "slot_mode": "slot_arg",
                "event": "dns.resolve",
                "params": [
                    {"name": "src_ip", "type": "bytes"},
                    {"name": "server_ip", "type": "bytes"},
                    {"name": "qname_wire", "type": "bytes"},
                    {"name": "txid", "type": "int"},
                    {"name": "qtype", "type": "int"},
                ],
                "is_api": True,
            },
            {
                "name": "dns_rx_inject",
                "target": "dns_resolver",
                "slot_mode": "slot_arg",
                "event": "dns.rx",
                "params": [{"name": "payload", "type": "bytes"}],
                "is_api": True,
            },
            {
                "name": "eth_set_ttl",
                "target": "eth_ipv4_icmp",
                "slot_mode": "singleton",
                "event": "cfg.set_ttl",
                "params": [{"name": "ttl", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "ip6_set_hlim",
                "target": "ipv6_icmpv6",
                "slot_mode": "singleton",
                "event": "cfg.set_hlim",
                "params": [{"name": "hlim", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "mcast_join",
                "target": "igmpv2_host",
                "slot_mode": "slot_arg",
                "event": "app.join",
                "params": [
                    {"name": "slot_id", "type": "int"},
                    {"name": "local_ip", "type": "bytes"},
                    {"name": "group_ip", "type": "bytes"},
                ],
                "is_api": True,
            },
            {
                "name": "mcast_leave",
                "target": "igmpv2_host",
                "slot_mode": "slot_arg",
                "event": "app.leave",
                "params": [],
                "is_api": True,
            },
            {
                "name": "mcast6_join",
                "target": "mldv2_host",
                "slot_mode": "slot_arg",
                "event": "app.join",
                "params": [
                    {"name": "slot_id", "type": "int"},
                    {"name": "local_ip", "type": "bytes"},
                    {"name": "group_ip", "type": "bytes"},
                ],
                "is_api": True,
            },
            {
                "name": "mcast6_leave",
                "target": "mldv2_host",
                "slot_mode": "slot_arg",
                "event": "app.leave",
                "params": [],
                "is_api": True,
            },
            {
                "name": "dhcp6_start",
                "target": "dhcpv6_client",
                "slot_mode": "singleton",
                "event": "dhcp6.start",
                "params": [
                    {"name": "mac", "type": "bytes"},
                    {"name": "ll_ip", "type": "bytes"},
                    {"name": "mode", "type": "int"},
                    {"name": "xid", "type": "int"},
                ],
                "is_api": True,
            },
            {
                "name": "dhcp6_release",
                "target": "dhcpv6_client",
                "slot_mode": "singleton",
                "event": "dhcp6.release",
                "params": [],
                "is_api": True,
            },
            {
                "name": "eth_set_vlan",
                "target": "eth_ipv4_icmp",
                "slot_mode": "singleton",
                "event": "cfg.set_vlan",
                "params": [
                    {"name": "vlan_id", "type": "int"},
                    {"name": "pcp", "type": "int"},
                ],
                "is_api": True,
            },
            {
                "name": "eth_set_raw",
                "target": "eth_ipv4_icmp",
                "slot_mode": "singleton",
                "event": "cfg.set_raw",
                "params": [{"name": "enabled", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "ip6_set_vlan",
                "target": "ipv6_icmpv6",
                "slot_mode": "singleton",
                "event": "cfg.set_vlan",
                "params": [
                    {"name": "vlan_id", "type": "int"},
                    {"name": "pcp", "type": "int"},
                ],
                "is_api": True,
            },
            {
                "name": "ip6_set_raw",
                "target": "ipv6_icmpv6",
                "slot_mode": "singleton",
                "event": "cfg.set_raw",
                "params": [{"name": "enabled", "type": "int"}],
                "is_api": True,
            },
            {
                "name": "autoip_start",
                "target": "autoip_client",
                "slot_mode": "singleton",
                "event": "autoip.start",
                "params": [
                    {"name": "mac", "type": "bytes"},
                    {"name": "seed", "type": "int"},
                    {"name": "vlan_tci", "type": "int"},
                ],
                "is_api": True,
            },
            {
                "name": "autoip_stop",
                "target": "autoip_client",
                "slot_mode": "singleton",
                "event": "autoip.stop",
                "params": [],
                "is_api": True,
            },
            {
                "name": "sntp_query",
                "target": "sntp_client",
                "slot_mode": "singleton",
                "event": "sntp.query",
                "params": [
                    {"name": "src_ip", "type": "bytes"},
                    {"name": "server_ip", "type": "bytes"},
                    {"name": "orig_sec", "type": "int"},
                ],
                "is_api": True,
            },
            {
                "name": "pool_alloc",
                "target": "frame_pool",
                "slot_mode": "singleton",
                "event": "pool.alloc",
                "params": [],
                "is_api": False,
            },
            {
                "name": "pool_free",
                "target": "frame_pool",
                "slot_mode": "singleton",
                "event": "pool.free",
                "params": [],
                "is_api": False,
            },
            {
                "name": "pool_reset",
                "target": "frame_pool",
                "slot_mode": "singleton",
                "event": "pool.reset",
                "params": [],
                "is_api": False,
            },
            *[
                {
                    "name": ep_n,
                    "target": "sys_port",
                    "slot_mode": "singleton",
                    "event": ev_n,
                    "params": [],
                    "is_api": False,
                }
                for ep_n, ev_n in (
                    ("port_sem_alloc", "port.sem_alloc"),
                    ("port_sem_free", "port.sem_free"),
                    ("port_mbox_alloc", "port.mbox_alloc"),
                    ("port_mbox_free", "port.mbox_free"),
                    ("port_thread_spawn", "port.thread_spawn"),
                    ("port_thread_join", "port.thread_join"),
                )
            ],
        ],
    }


def main():
    fw = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_FRAMEWORK
    B = _load_builder(fw)

    outputs = [
        (ROOT / "model/arch/sys_port.json", build_sys_port(B)),
        (ROOT / "model/arch/frame_pool.json", build_frame_pool(B)),
        (ROOT / "model/arch/stack_actor.json", build_stack_actor(B)),
        (ROOT / "model/stack/arp_neighbor.json", build_arp_neighbor(B)),
        (ROOT / "model/stack/ipv4_reass.json", build_ipv4_reass(B)),
        (ROOT / "model/stack/ndp_neighbor.json", build_ndp_neighbor(B)),
        (ROOT / "model/stack/ipv6_reass.json", build_ipv6_reass(B)),
        (ROOT / "model/stack/eth_ipv4_icmp.json", build_eth_ipv4_icmp(B)),
        (ROOT / "model/stack/ipv6_icmpv6.json", build_ipv6_icmpv6(B)),
        (ROOT / "model/stack/udp_endpoint.json", build_udp_endpoint(B)),
        (ROOT / "model/stack/tcp_connection.json", build_tcp_connection(B)),
        (ROOT / "model/stack/dhcpv4_client.json", build_dhcpv4_client(B)),
        (ROOT / "model/stack/dns_resolver.json", build_dns_resolver(B)),
        (ROOT / "model/stack/igmpv2_host.json", build_igmpv2_host(B)),
        (ROOT / "model/stack/mldv2_host.json", build_mldv2_host(B)),
        (ROOT / "model/stack/dhcpv6_client.json", build_dhcpv6_client(B)),
        (ROOT / "model/stack/autoip_client.json", build_autoip_client(B)),
        (ROOT / "model/stack/sntp_client.json", build_sntp_client(B)),
    ]
    for path, mod in outputs:
        B.validate_and_dump(mod, path)
        print(f"OK IR: {path.relative_to(ROOT)} (rules={len(mod['transitions'])}, states={len(mod['states'])})")

    recipe_path = ROOT / "model/tcpip-stack-system.json"
    recipe_path.write_text(json.dumps(build_system_recipe(), indent=2) + "\n", encoding="utf-8")
    print(f"OK SYSTEM: {recipe_path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
