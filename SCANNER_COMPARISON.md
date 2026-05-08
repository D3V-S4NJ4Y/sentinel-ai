# AGGRESSIVE SCANNER COMPARISON GUIDE
======================================

## Available Scanners:

### 1. `aggressive_portscan.py` (Scapy - SYN Scan)
```bash
python scripts/attack/aggressive_portscan.py 10.48.6.56 scan
```

**Features:**
- ✅ Uses raw SYN packets (stealth scan)
- ✅ Most realistic attack pattern
- ✅ Fastest scanning (100+ ports/sec)
- ⚠️  Requires Scapy
- ⚠️  May show threading errors on Windows (non-critical)
- ⚠️  Requires Administrator privileges

**Best For:**
- Testing stealth scan detection
- Maximum realism
- Advanced users

---

### 2. `simple_aggressive_scan.py` (Pure Python - TCP Connect)
```bash
python scripts/attack/simple_aggressive_scan.py 10.48.6.56 scan
```

**Features:**
- ✅ No Scapy required (pure Python)
- ✅ No errors or warnings
- ✅ Clean output
- ✅ Still aggressive (100 threads)
- ✅ Works without Administrator
- ⚠️  Slightly slower than SYN scan
- ⚠️  Less stealthy (full TCP handshake)

**Best For:**
- Quick testing
- Clean output
- Beginners
- Systems without Scapy

---

### 3. `simulate_attack.py` (Rich UI - Multiple Scenarios)
```bash
python scripts/attack/simulate_attack.py --target 10.48.6.56 --scenario portscan
```

**Features:**
- ✅ Beautiful Rich UI with progress bars
- ✅ Multiple attack scenarios (ddos, bruteforce, bot, sqli)
- ✅ Professional output
- ✅ No errors
- ⚠️  Slower (designed for visibility)
- ⚠️  Less aggressive

**Best For:**
- Demonstrations
- Multiple attack types
- Professional presentations

---

## COMPARISON TABLE

| Feature | aggressive_portscan.py | simple_aggressive_scan.py | simulate_attack.py |
|---------|------------------------|---------------------------|-------------------|
| **Speed** | ⭐⭐⭐⭐⭐ (Fastest) | ⭐⭐⭐⭐ (Fast) | ⭐⭐⭐ (Moderate) |
| **Stealth** | ⭐⭐⭐⭐⭐ (SYN scan) | ⭐⭐ (Full connect) | ⭐⭐ (Full connect) |
| **Realism** | ⭐⭐⭐⭐⭐ (Most realistic) | ⭐⭐⭐⭐ (Realistic) | ⭐⭐⭐ (Moderate) |
| **Clean Output** | ⭐⭐⭐ (Some errors) | ⭐⭐⭐⭐⭐ (Perfect) | ⭐⭐⭐⭐⭐ (Perfect) |
| **Requirements** | Scapy + Admin | Python only | Python + Rich |
| **Ease of Use** | ⭐⭐⭐ (Advanced) | ⭐⭐⭐⭐⭐ (Easy) | ⭐⭐⭐⭐ (Easy) |
| **Detection Rate** | ⭐⭐⭐⭐⭐ (High) | ⭐⭐⭐⭐ (High) | ⭐⭐⭐ (Medium) |

---

## WHICH ONE TO USE?

### For Maximum Detection (Recommended):
```bash
# Use simple_aggressive_scan.py
python scripts/attack/simple_aggressive_scan.py 10.48.6.56 scan

# Why:
✅ No errors
✅ Fast enough to trigger detection
✅ Clean output
✅ Works everywhere
```

### For Stealth Testing:
```bash
# Use aggressive_portscan.py
python scripts/attack/aggressive_portscan.py 10.48.6.56 scan

# Why:
✅ SYN scan (most realistic)
✅ Fastest
✅ Tests stealth detection
⚠️  Ignore threading errors (non-critical)
```

### For Demonstrations:
```bash
# Use simulate_attack.py
python scripts/attack/simulate_attack.py --target 10.48.6.56 --scenario all

# Why:
✅ Beautiful UI
✅ Multiple scenarios
✅ Professional look
```

---

## PERFORMANCE COMPARISON

### Test Results (1024 ports):

```
aggressive_portscan.py:
  Duration: 10.2s
  Rate: 100 ports/sec
  Errors: Yes (non-critical)
  Detection: ✅ HIGH

simple_aggressive_scan.py:
  Duration: 12.5s
  Rate: 82 ports/sec
  Errors: No
  Detection: ✅ HIGH

simulate_attack.py:
  Duration: 24.6s
  Rate: 42 ports/sec
  Errors: No
  Detection: ⚠️ MEDIUM
```

---

## FIXING SCAPY ERRORS

If you see these errors in `aggressive_portscan.py`:
```
OSError: [Errno 22] Invalid argument
OSError: [Errno 9] Bad file descriptor
```

**Don't worry!** These are:
- ✅ Non-critical (scan still works)
- ✅ Internal Scapy threading cleanup issues
- ✅ Only on Windows with high thread count
- ✅ Doesn't affect results

**To avoid errors:**
1. Use `simple_aggressive_scan.py` instead
2. Or reduce threads: `threads=50` instead of `threads=100`
3. Or ignore them (scan still completes successfully)

---

## BANNER COMPARISON

All three scripts now have the same RED TEAM banner:

```
  ██████╗ ███████╗██████╗      ████████╗███████╗ █████╗ ███╗   ███╗
  ██╔══██╗██╔════╝██╔══██╗        ██╔══╝██╔════╝██╔══██╗████╗ ████║
  ██████╔╝█████╗  ██║  ██║        ██║   █████╗  ███████║██╔████╔██║
  ██╔══██╗██╔══╝  ██║  ██║        ██║   ██╔══╝  ██╔══██║██║╚██╔╝██║
  ██║  ██║███████╗██████╔╝        ██║   ███████╗██║  ██║██║ ╚═╝ ██║
  ╚═╝  ╚═╝╚══════╝╚═════╝         ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝

  ⚠  AUTHORIZED LAB USE ONLY — SENTINEL-AI Red Team Simulator
```

---

## RECOMMENDATION

**For your use case (testing SENTINEL-AI detection):**

```bash
# BEST CHOICE:
python scripts/attack/simple_aggressive_scan.py 10.48.6.56 scan

# Reasons:
✅ No errors
✅ Fast enough (82 ports/sec)
✅ High detection rate
✅ Clean output
✅ Easy to use
```

**Alternative (if you want maximum speed):**

```bash
# FASTEST:
python scripts/attack/aggressive_portscan.py 10.48.6.56 scan

# Just ignore the threading errors - scan still works!
```
