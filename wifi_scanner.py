import subprocess


# ---------------------------
# WIFI SCAN FUNCTION
# ---------------------------
def scan_wifi():
    command = "netsh wlan show networks mode=bssid"
    output = subprocess.check_output(command, shell=True).decode(errors="ignore")

    networks = []
    ssid = ""
    authentication = ""
    bssid = ""
    signal = ""

    for line in output.split("\n"):
        line = line.strip()

        if line.startswith("SSID"):
            ssid = line.split(":")[1].strip()

        elif line.startswith("Authentication"):
            authentication = line.split(":")[1].strip()

        elif line.startswith("BSSID"):
            bssid = line.split(":")[1].strip()

        elif line.startswith("Signal"):
            signal = line.split(":")[1].strip()
            networks.append((ssid, authentication, bssid, signal))

    return networks


# ---------------------------
# FAKE WIFI DETECTION
# ---------------------------
def detect_fake_wifi(networks):

    suspicious = []
    ssid_map = {}

    for net in networks:
        ssid, auth, bssid, signal = net

        if ssid not in ssid_map:
            ssid_map[ssid] = []

        ssid_map[ssid].append(net)

    for ssid, net_list in ssid_map.items():

        if len(net_list) > 1:

            auth_types = set([n[1] for n in net_list])

            # If same SSID but different authentication types
            if len(auth_types) > 1:
                suspicious.extend(net_list)

    return suspicious

# ---------------------------
# SECURITY CLASSIFICATION
# ---------------------------
def is_evil_twin(target, networks):
    """
    Detect if a network is an evil twin based on:
    - Same SSID
    - Different security
    - Target is weaker/insecure (e.g., Open)
    """

    for net in networks:
        if net["ssid"] == target["ssid"]:

            # If security differs
            if net["auth"] != target["auth"]:

                # Mark only weaker one (Open / WEP) as evil twin
                if "OPEN" in target["auth"].upper() or "WEP" in target["auth"].upper():
                    return True

    return False


def classify_network(auth, is_evil=False):
    """
    Classify network security and risk level
    """

    auth = auth.upper()

    # 🚨 Evil Twin takes highest priority
    if is_evil:
        return "Suspicious", "High Risk (Possible Evil Twin)"

    # 🔓 Security classification
    if "OPEN" in auth:
        return "Insecure", "High Risk"

    elif "WEP" in auth:
        return "Insecure", "High Risk"

    elif "WPA3" in auth:
        return "Secure", "Low Risk"

    elif "WPA2" in auth:
        return "Secure", "Low Risk"

    elif "WPA" in auth:
        return "Secure", "Medium Risk"

    else:
        return "Unknown", "Unknown"


def process_networks(networks):
    """
    Main processing function
    networks = list of dicts:
    {
        "ssid": "...",
        "auth": "...",
        "signal": ...
    }
    """

    results = []

    for net in networks:
        same_ssid_networks = [n for n in networks if n["ssid"] == net["ssid"]]

        # Detect evil twin
        evil = is_evil_twin(net, same_ssid_networks)

        # Classify network
        security, risk = classify_network(net["auth"], evil)

        results.append({
            "ssid": net["ssid"],
            "auth": net["auth"],
            "security": security,
            "risk": risk
        })

    return results
def suggest_best_network(networks):
    best_network = None
    highest_score = -9999

    for net in networks:
        ssid = net[0]
        security = net[1]
        signal = int(net[2])

        score = 0

        # Security scoring
        if "WPA3" in security:
            score += 50
        elif "WPA2" in security:
            score += 40
        elif "WPA" in security:
            score += 30
        elif "WEP" in security or "Open" in security:
            score -= 100

        # Signal strength (convert negative to positive score)
        score += (100 + signal)

        # Fake WiFi detection (duplicate SSID)
        ssid_count = [n[0] for n in networks].count(ssid)
        if ssid_count > 1:
            score -= 200

        if score > highest_score:
            highest_score = score
            best_network = ssid

    return best_network
# ---------------------------
# TRAFFIC ANALYSIS USING TSHARK
# ---------------------------


def analyze_traffic():

    try:
        command = [
            r"C:\Program Files\Wireshark\tshark.exe",
            "-i", "1",
            "-a", "duration:8",
            "-Y", "tcp.port == 80"
        ]

        output = subprocess.check_output(
            command,
            stderr=subprocess.DEVNULL
        )

        if output:
            return "⚠ Port 80 (HTTP) Traffic Detected!"
        else:
            return "No Unencrypted HTTP Traffic Found."

    except subprocess.CalledProcessError:
        return "No HTTP Traffic Found (Capture Successful)."

    except Exception as e:
        return f"Traffic Analysis Failed: {str(e)}"