import json
import os
import ipaddress
import argparse
import math
import re
from collections import Counter

def load_whitelist():
    config_path = "config.json"
    defaults = {"microsoft.com", "google.com", "windows.com", "localhost", "wpad", "local", "internal"}
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                wl = cfg.get("whitelist", {}).get("domains", [])
                if wl:
                    return set(d.lower() for d in wl)
        except Exception:
            pass
    return defaults

WHITELIST_DOMAINS = load_whitelist()

def is_valid_investigatable_ip(ip_str):
    if not ip_str or not isinstance(ip_str, str): return False
    clean = ip_str.strip()
    if clean in ("0.0.0.0", "255.255.255.255", "255.255.255.0", "127.0.0.1", "::1"): return False
    try:
        ip = ipaddress.ip_address(clean)
        return not (ip.is_multicast or ip.is_loopback or ip.is_unspecified or ip.is_reserved or ip.is_link_local)
    except ValueError:
        return False

def is_public_ip(ip_str):
    if not is_valid_investigatable_ip(ip_str): return False
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return not ip.is_private
    except ValueError: return False

def is_valid_hash(hash_str):
    if not hash_str or not isinstance(hash_str, str): return False
    h = hash_str.strip()
    return len(h) == 32 and h not in ["-", ""] and not all(c == '0' for c in h)

def calculate_entropy(text):
    if not text: return 0
    text_len = len(text)
    frequencies = Counter(text)
    return round(-sum((count / text_len) * math.log2(count / text_len) for count in frequencies.values()), 4)

def get_rarity_score(value, counter):
    if not value or not counter: return 100.0
    total = sum(counter.values())
    count = counter.get(value, 0)
    return round((1.0 - (count / total)) * 100, 1) if total > 0 else 100.0

def extract_from_text(text, victim_ip, attacker_ip):
    """Trích xuất động IP và Domain từ văn bản thô bằng Regex."""
    found = {"ip": [], "domain": []}
    if not text or not isinstance(text, str): return found
    
    ip_pattern = r'\b\d{1,3}(?:\.\d{1,3}){3}\b'
    domain_pattern = r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,6}\b'
    
    ips = re.findall(ip_pattern, text)
    for ip in ips:
        if ip not in [victim_ip, attacker_ip] and is_valid_investigatable_ip(ip):
            found["ip"].append(ip)
            
    domains = re.findall(domain_pattern, text)
    noise_exts = {'.exe', '.dll', '.sys', '.lnk', '.tmp', '.ini', '.dat', '.php', '.jpg', '.jpeg', '.png', '.gif'}
    for dom in domains:
        dom_low = dom.lower()
        if not any(dom_low.endswith(ext) for ext in noise_exts) and not re.match(ip_pattern, dom):
            is_whitelisted = dom_low in WHITELIST_DOMAINS or any(dom_low.endswith("." + wl) for wl in WHITELIST_DOMAINS)
            if not is_whitelisted:
                found["domain"].append(dom)
                
    return found

def extract_iocs(log_file, network_file, triage_file, recon_file, output_file):
    pools = {"ip": {}, "hash": {}, "domain": {}}
    
    attacker_ip = None
    victim_ip = None
    if os.path.exists(triage_file):
        try:
            with open(triage_file, 'r', encoding='utf-8') as f:
                d = json.load(f)
                ents = d.get("inferred_entities", {})
                victim_ip = ents.get("victim_ip")
                attacker_ip = ents.get("attacker_ip")
                for v in ents.values():
                    v_str = str(v).lower()
                    if is_public_ip(v_str):
                        pools["ip"][v_str] = {"score": 10000, "contexts": {"Primary Triage Entity"}, "sources": {"triage"}, "orig": v_str}
        except Exception: pass

    path_stats = Counter()
    rel_stats = Counter()
    host_data = {}
    if os.path.exists(log_file):
        try:
            with open(log_file, 'r', encoding='utf-8') as f:
                host_data = json.load(f)
                for proc in host_data.get("suspicious_processes", []):
                    img = proc.get("image", "").lower()
                    p_img = proc.get("parent_image", "").lower()
                    if img: path_stats[os.path.dirname(img)] += 1
                    if img and p_img: rel_stats[f"{p_img}->{img}"] += 1
        except Exception: pass

    def add_ioc(itype, val, score, context, src, entity_name=None):
        if not val: return
        val_low = str(val).lower()
        pool = pools[itype]
        
        if itype == "hash" and entity_name:
            for existing_val, d in pool.items():
                if d.get("entity") == entity_name.lower():
                    if score > d["score"]:
                        del pool[existing_val]
                        break
                    else: return
        
        if val_low not in pool:
            pool[val_low] = {"score": 0, "contexts": set(), "sources": set(), "orig": val, "entity": entity_name.lower() if entity_name else None}
        
        pool[val_low]["score"] += score
        pool[val_low]["contexts"].add(context)
        pool[val_low]["sources"].add(src)

    # 1. Host Analysis
    if host_data:
        for proc in host_data.get("suspicious_processes", []):
            img = proc.get("image", "")
            cmd = proc.get("command_line", "")
            p_img = proc.get("parent_image", "")
            
            p_rarity = get_rarity_score(os.path.dirname(img).lower(), path_stats)
            r_rarity = get_rarity_score(f"{p_img}->{img}".lower(), rel_stats)
            
            md5 = (proc.get("hashes") or {}).get("MD5")
            if md5 and is_valid_hash(md5):
                add_ioc("hash", md5, 100 + p_rarity + r_rarity, f"Execution: {os.path.basename(img)}", "host_proc", entity_name=os.path.basename(img))
            
            dynamic = extract_from_text(cmd, victim_ip, attacker_ip)
            cmd_lower = cmd.lower()
            is_pivot_cmd = any(k in cmd_lower for k in ["portproxy", "connectaddress", "listenaddress", "ssh ", "hydra", "nmap"])
            for ip in dynamic["ip"]:
                is_pub = is_public_ip(ip)
                score = (250 if is_pub else 200) if is_pivot_cmd else (150 if is_pub else 50)
                ctx = f"Lateral pivot target ({os.path.basename(img)})" if is_pivot_cmd else f"Found in command of {os.path.basename(img)}"
                add_ioc("ip", ip, score, ctx, "host_cmd_regex")
            
            for dom in dynamic["domain"]:
                ent = calculate_entropy(dom)
                add_ioc("domain", dom, 150 + (ent * 40), f"Found in command of {os.path.basename(img)}", "host_cmd_regex")

        for ip in host_data.get("unique_external_ips", []):
            is_pub = is_public_ip(ip)
            if ip != victim_ip and ip != attacker_ip:
                score = 200 if is_pub else 30
                add_ioc("ip", ip, score, "External IP from host logs", "host_log_ip")

    # 2. Network Analysis
    if os.path.exists(network_file):
        try:
            with open(network_file, 'r', encoding='utf-8') as f:
                net_data = json.load(f)
                for ip in net_data.get("distinct_dest_ips", []):
                    is_pub = is_public_ip(ip)
                    if ip != victim_ip and ip != attacker_ip:
                        score = 150 if is_pub else 20
                        add_ioc("ip", ip, score, "Network stream target", "net_stream")
                
                for domain in net_data.get("extracted_artifacts", {}).get("dns_queries", []):
                    clean = domain.strip().lower().rstrip('.')
                    if clean and "." in clean and not is_public_ip(clean):
                        is_whitelisted = clean in WHITELIST_DOMAINS or any(clean.endswith("." + wl) for wl in WHITELIST_DOMAINS)
                        if not is_whitelisted:
                            ent = calculate_entropy(clean.split('.')[0])
                            add_ioc("domain", clean, 100 + (ent * 50), f"DNS Query (Entropy: {ent})", "net_dns")
        except Exception: pass

    # 3. Recon Enrichment
    if os.path.exists(recon_file):
        try:
            with open(recon_file, 'r', encoding='utf-8') as f:
                r_data = json.load(f)
                dom = r_data.get("sources", {}).get("abuseipdb", {}).get("domain")
                if dom and "." in dom:
                    dom_low = dom.lower()
                    is_whitelisted = dom_low in WHITELIST_DOMAINS or any(dom_low.endswith("." + wl) for wl in WHITELIST_DOMAINS)
                    if not is_whitelisted:
                        add_ioc("domain", dom, 50, "Associated domain from OSINT", "recon_enrich")
        except Exception: pass

    # 4. Global Risk-Ranked Export (Thay cho tỷ lệ cứng 5:5:5)
    all_iocs = []
    for itype in ["ip", "hash", "domain"]:
        for item in pools[itype].values():
            all_iocs.append({
                "type": itype, 
                "value": item["orig"], 
                "score": round(item["score"], 1),
                "context": " | ".join(list(item["contexts"])[:2]), 
                "sources": list(item["sources"])
            })

    # Sắp xếp theo score giảm dần và ưu tiên tương quan đa nguồn
    all_iocs.sort(key=lambda x: x["score"] + (50 if len(x["sources"]) > 1 else 0), reverse=True)
    final_iocs = [i for i in all_iocs if i["score"] >= 50][:15]
    if not final_iocs and all_iocs:
        final_iocs = all_iocs[:10]

    output_data = {
        "metadata": {"engine": "Dynamic Context-Ranked Extraction", "author": "Orchestrator"}, 
        "iocs": final_iocs
    }
    
    os.makedirs(os.path.dirname(os.path.abspath(output_file)), exist_ok=True)
    with open(output_file, 'w', encoding='utf-8') as f: 
        json.dump(output_data, f, indent=4)
    print(f"[+] Dynamic Context-Ranked Extraction complete. Saved -> {output_file}")

if __name__ == "__main__":
    default_reports = "./reports"
    if os.path.exists("config.json"):
        try:
            with open("config.json", "r", encoding="utf-8") as f:
                default_reports = json.load(f).get("default_paths", {}).get("reports_dir", "./reports")
        except Exception:
            pass

    p = argparse.ArgumentParser()
    p.add_argument("--log-file", default=os.path.join(default_reports, "log_collector_result.json"))
    p.add_argument("--net-file", default=os.path.join(default_reports, "network_analyzer_result.json"))
    p.add_argument("--triage-file", default=os.path.join(default_reports, "triage_context.json"))
    p.add_argument("--recon-file", default=os.path.join(default_reports, "recon_result.json"))
    p.add_argument("--output", default=os.path.join(default_reports, "pivot_manifest.json"))
    args = p.parse_args()
    extract_iocs(args.log_file, args.net_file, args.triage_file, args.recon_file, args.output)
