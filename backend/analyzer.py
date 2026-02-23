import requests
from collections import defaultdict

# Track how many times each IP appears
ip_counter = defaultdict(int)
# Cache GeoIP results so we don't call API repeatedly for same IP
geo_cache = {}

def get_geo_info(ip):
    """Get location info for an IP address using ip-api.com (free, no key needed)"""
    
    # Skip private/local IPs — they won't have GeoIP data
    if ip.startswith("192.168") or ip.startswith("10.") or ip.startswith("127."):
        return {
            "country": "Local Network",
            "city": "N/A",
            "region": "N/A",
            "isp": "N/A",
            "lat": 0,
            "lon": 0,
            "flag": "🏠"
        }
    
    # Return cached result if we've seen this IP before
    if ip in geo_cache:
        return geo_cache[ip]
    
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        data = response.json()
        
        if data["status"] == "success":
            result = {
                "country": data.get("country", "Unknown"),
                "city": data.get("city", "Unknown"),
                "region": data.get("regionName", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "lat": data.get("lat", 0),
                "lon": data.get("lon", 0),
                "flag": get_flag_emoji(data.get("countryCode", ""))
            }
        else:
            result = {"country": "Unknown", "city": "N/A", "region": "N/A", "isp": "N/A", "lat": 0, "lon": 0, "flag": "🌐"}
        
        # Save to cache
        geo_cache[ip] = result
        return result
        
    except Exception as e:
        return {"country": "Lookup Failed", "city": "N/A", "region": "N/A", "isp": "N/A", "lat": 0, "lon": 0, "flag": "❓"}

def get_flag_emoji(country_code):
    """Convert country code to flag emoji (e.g. IN -> 🇮🇳)"""
    if not country_code or len(country_code) != 2:
        return "🌐"
    # Flag emojis are built from regional indicator letters
    return chr(0x1F1E6 + ord(country_code[0]) - ord('A')) + \
           chr(0x1F1E6 + ord(country_code[1]) - ord('A'))

def analyze_packet(packet_info):
    """Add GeoIP info and threat analysis to a captured packet"""
    
    src_ip = packet_info["src_ip"]
    dst_ip = packet_info["dst_ip"]
    
    # Count how many times this source IP has appeared
    ip_counter[src_ip] += 1
    
    # Get GeoIP for both source and destination
    src_geo = get_geo_info(src_ip)
    dst_geo = get_geo_info(dst_ip)
    
    # Add geo info to packet data
    packet_info["src_country"] = f"{src_geo['flag']} {src_geo['country']}"
    packet_info["src_city"] = src_geo["city"]
    packet_info["src_isp"] = src_geo["isp"]
    packet_info["dst_country"] = f"{dst_geo['flag']} {dst_geo['country']}"
    
    # Extra threat flag: if same IP appears too many times = possible scan
    if ip_counter[src_ip] > 20:
        packet_info["flag"] = "🚨 High Frequency IP"
    
    return packet_info

def print_packet(packet_info):
    """Pretty print a packet with GeoIP info"""
    print(f"[{packet_info['time']}] {packet_info['src_ip']} ({packet_info['src_country']}, {packet_info['src_city']}) "
          f"→ {packet_info['dst_ip']} ({packet_info['dst_country']}) | "
          f"{packet_info['protocol']} | {packet_info['size']} bytes | {packet_info['flag']}")