# Beelzebub Honeypot Analysis Summary

## Data Overview
- **Log Files Analyzed**: 30 files
- **SSH Events**: 129,784
- **HTTP Events**: 5,883
- **TCP Events**: 21,237 (all MongoDB attempts)

## SSH Attack Analysis

### Top Targeted Users
| User | Count |
|------|-------|
| (empty) | 26,924 |
| root | 23,584 |
| 0 | 17,846 |
| admin | 11,367 |
| sol | 4,352 |
| ubuntu | 3,748 |

### Top Passwords
| Password | Count |
|----------|-------|
| (empty) | 77,665 |
| 0 | 17,853 |
| admin123 | 7,654 |
| 345gs5662d34 | 2,789 |
| 3245gs5662d34 | 2,763 |

### Command Analysis
- **Total Commands with Download Tools**: 42 unique commands
- **Primary Download Tools**: wget, curl, ftp, tftp
- **Target Directories**: /tmp, /etc

### Malicious URLs (Top 10)
| URL | Count |
|-----|-------|
| https://31.57.216.121/sh | 53 |
| https://46.151.182.82/sh | 7 |
| http://195.177.94.68:23165/s/kal64 | 14 |
| http://195.177.94.68:23165/s/kswpad | 14 |
| http://195.177.94.68:23165/s/amd64 | 14 |

### C2 Infrastructure
**Main Server (195.177.94.68)**:
- Ports: 23165, 34656, 65415
- Files: kal64, amd64, linux, kswpad
- Distribution: /s (small), /b (big), /t (temp)

**Secondary Server (195.177.94.62)**:
- Port: 34265
- Same file structure

**Additional Servers**:
- 216.203.20.139:56112 (kal64, amd64)
- 88.214.20.14:80 (sshbins.sh)
- 202.155.10.112:80 (shr)

### SSH Key Exfiltration
- **Type**: RSA key (277 bytes)
- **Format**: Standard SSH public key
- **Occurrences**: 3,052 events
- **Purpose**: Likely SSH key harvesting or credential stuffing

## HTTP Attack Analysis

### HTTP Methods
| Method | Count |
|--------|-------|
| GET | 5,187 |
| HEAD | 379 |
| POST | 314 |
| DELETE | 2 |
| OPTIONS | 1 |

### Top User Agents
| User Agent | Count |
|------------|-------|
| curl/8.7.1 | 4,303 |
| Docker-Client/20.10.21 (linux) | 396 |
| libredtail-http | 249 |

### Target Infrastructure
**Primary Target**: 194.199.227.87:2375 (Docker API)
- Endpoint: /_ping (Docker health check)
- Port: 2375 (Docker daemon)

**Paths**:
- /_ping (340 hits)
- / (267 hits)
- /containers (146+ hits)
- /version (40+ hits)

**Conclusion**: Docker API enumeration/attack - looking for exposed Docker daemons

## TCP/MongoDB Attack Analysis

### MongoDB Attempts
- **Total**: 21,237 events
- **Description**: MongoDB 4.4.0

### MongoDB Protocol Analysis
- **Operation Codes Detected**: 1663315566 (UNKNOWN), 1835213870 (UNKNOWN)
- **Attack Attempts**: 977 (4.6% of total)

### Attack Indicators
1. **Malformed Headers**: Commands with incorrect length fields
2. **Abnormal Lengths**: Claimed lengths up to 1,895,825,408 bytes vs actual ~256 bytes
3. **Non-Valid-opcode**: 1663315566 is not a valid MongoDB operation code

### Attack Source IPs
Top attacking IPs (100% attack rate):
- 3.129.187.38 (36 attempts)
- 167.99.154.100 (26 attempts)
- 147.182.209.206 (26 attempts)

### Attack Pattern
These appear to be **version fingerprinting or vulnerability scanning** attempts where attackers send malformed MongoDB handshake packets to:
1. Identify MongoDB version
2. Check for unpatched vulnerabilities
3. Probe for authentication bypass

## Key Findings

1. **Multi-Vector Attack**: SSH brute force, malware distribution, Docker API scanning, MongoDB fingerprinting
2. **Malware Distribution**: 42 unique download commands targeting /tmp and /etc
3. **C2 Infrastructure**: Multiple servers with coordinated file distribution
4. **Automated Tools**: curl/8.7.1, Docker API enumeration tools
5. **SSH Key Harvesting**: 3,052 attempts to extract/replace SSH keys

## Recommendations

1. **Block C2 IPs**:
   - 195.177.94.68, 195.177.94.62
   - 216.203.20.139
   - 88.214.20.14
   - 3.129.187.38 (MongoDB attacker)

2. **Harden SSH**:
   - Disable password authentication
   - Use key-based auth only
   - Change default ports

3. **Protect Docker API**:
   - Never expose Docker API without authentication
   - Use TLS and access controls

4. **MongoDB Security**:
   - Ensure MongoDB is not exposed to public
   - Use authentication
   - Update to patched versions
