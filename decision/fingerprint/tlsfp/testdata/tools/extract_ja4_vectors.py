"""Extract TCP ClientHellos + expected JA4/JA4_r/JA4_o/JA4_ro from the FoxIO JA4
repository (commit a9fcfd2^, python/test/testdata/*.json + pcap/*) into
testdata/ja4/. Usage: python extract_ja4_vectors.py <ja4-repo-checkout> <outdir>
Test-only tooling; not used at runtime."""
import json, os, struct, sys, glob

def read_pcap(path):
    b = open(path, 'rb').read()
    pk = []
    if b[:4] in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'):
        le = b[:4] == b'\xd4\xc3\xb2\xa1'
        e = '<' if le else '>'
        link = struct.unpack(e + 'I', b[20:24])[0]
        o = 24
        while o + 16 <= len(b):
            _, _, cl, _ = struct.unpack(e + 'IIII', b[o:o+16]); o += 16
            pk.append((link, b[o:o+cl])); o += cl
    else:  # pcapng
        o = 0; links = {}; idb = 0
        e = '<'
        while o + 12 <= len(b):
            t, l = struct.unpack(e + 'II', b[o:o+8])
            if t == 0x0A0D0D0A:
                if b[o+8:o+12] == b'\x4d\x3c\x2b\x1a': e = '<'
                else: e = '>'
                t, l = struct.unpack(e + 'II', b[o:o+8])
            body = b[o+8:o+l-4]
            if t == 1:
                links[idb] = struct.unpack(e + 'H', body[:2])[0]; idb += 1
            elif t == 6:
                iid, _, _, cl, _ = struct.unpack(e + 'IIIII', body[:20])
                pk.append((links.get(iid, 1), body[20:20+cl]))
            elif t == 3:
                cl = struct.unpack(e + 'I', body[:4])[0]
                pk.append((links.get(0, 1), body[4:4+cl]))
            o += l
    return pk

def tcp_payload(link, d):
    # returns (src, sport, dst, dport, seq, payload) or None
    if link == 1: d = d[14:] if d[12:14] != b'\x81\x00' else d[18:]; et = None
    elif link == 113: d = d[16:]
    elif link == 101: pass
    elif link == 0: d = d[4:]
    else: return None
    if not d: return None
    v = d[0] >> 4
    if v == 4:
        ihl = (d[0] & 15) * 4
        if d[9] != 6: return None
        src = '.'.join(map(str, d[12:16])); dst = '.'.join(map(str, d[16:20]))
        tl = struct.unpack('>H', d[2:4])[0]
        t = d[ihl:tl]
    elif v == 6:
        if d[6] != 6: return None
        import ipaddress
        src = str(ipaddress.IPv6Address(d[8:24])); dst = str(ipaddress.IPv6Address(d[24:40]))
        t = d[40:]
    else:
        return None
    if len(t) < 20: return None
    sp, dp, seq = struct.unpack('>HHI', t[:8])
    off = (t[12] >> 4) * 4
    return src, str(sp), dst, str(dp), seq, t[off:]

def main(repo, out):
    os.makedirs(out, exist_ok=True)
    seen = set(); manifest = []
    for jf in sorted(glob.glob(os.path.join(repo, 'python/test/testdata/*.json'))):
        name = os.path.basename(jf)[:-5]
        try: exp = json.load(open(jf))
        except Exception: continue
        exp = [r for r in exp if isinstance(r, dict) and str(r.get('JA4.1', '')).startswith('t')]
        if not exp: continue
        pc = os.path.join(repo, 'pcap', name)
        if not os.path.exists(pc): continue
        flows = {}
        for link, d in read_pcap(pc):
            r = tcp_payload(link, d)
            if not r or not r[5]: continue
            flows.setdefault((r[0], r[1], r[2], r[3]), []).append((r[4], r[5]))
        for r in exp:
            key = (r['src'], r['srcport'], r['dst'], r['dstport'])
            segs = flows.get(key)
            if not segs: continue
            seen_seq = {}
            for s, p in segs: seen_seq.setdefault(s, p)
            data = b''.join(p for _, p in sorted(seen_seq.items()))
            # reassemble handshake from TLS records
            hs = b''; o = 0
            while o + 5 <= len(data) and data[o] == 0x16:
                l = struct.unpack('>H', data[o+3:o+5])[0]
                hs += data[o+5:o+5+l]; o += 5 + l
            if len(hs) < 4 or hs[0] != 1: continue
            hl = int.from_bytes(hs[1:4], 'big')
            hs = hs[:4+hl]
            if len(hs) != 4 + hl: continue
            fn = '%s_%s.bin' % (name.split('.')[0], r['srcport'])
            if fn in seen: continue
            seen.add(fn)
            open(os.path.join(out, fn), 'wb').write(hs)
            manifest.append({'file': fn, 'source_pcap': name, 'sni': r.get('domain', ''),
                'ja4': r['JA4.1'], 'ja4_r': r['JA4_r.1'], 'ja4_o': r['JA4_o.1'], 'ja4_ro': r['JA4_ro.1']})
    json.dump(manifest, open(os.path.join(out, 'vectors.json'), 'w'), indent=1)
    print(len(manifest), 'vectors')

main(sys.argv[1], sys.argv[2])
