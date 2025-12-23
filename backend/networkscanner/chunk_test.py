
import re

def parse_port_spec_to_ranges(ports_spec):
    if not ports_spec:
        return [(1, 1024)]
    ps = str(ports_spec).strip()
    parts = [p.strip() for p in re.split(r"[;,]", ps) if p.strip()]
    ranges = []
    for p in parts:
        if "-" in p:
            try:
                start, end = p.split("-", 1)
                s = int(start)
                e = int(end)
                if s > e:
                    s, e = e, s
                ranges.append((max(1, s), min(65535, e)))
            except Exception:
                continue
        else:
            try:
                v = int(p)
                if 1 <= v <= 65535:
                    ranges.append((v, v))
            except Exception:
                continue
    if not ranges:
        return [(1, 1024)]
    return ranges

def split_ranges_into_chunks(ranges, chunk_size=128):
    chunks = []
    for s, e in ranges:
        current = s
        while current <= e:
            chunk_end = min(e, current + chunk_size - 1)
            if current == chunk_end:
                chunks.append(str(current))
            else:
                chunks.append(f"{current}-{chunk_end}")
            current = chunk_end + 1
    cleaned = [c for c in chunks if c and c.strip()]
    return cleaned

def estimate_nmap_chunks_for_ports(ports_spec, chunk_size=128):
    ranges = parse_port_spec_to_ranges(ports_spec)
    chunks = split_ranges_into_chunks(ranges, chunk_size=chunk_size)
    return chunks

print("Chunks for 1-1024:", estimate_nmap_chunks_for_ports("1-1024"))
print("Chunks for 1-1050:", estimate_nmap_chunks_for_ports("1-1050"))
