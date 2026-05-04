# 🛡️ SentinelTool: All-in-One Security Suite

A versatile cybersecurity utility designed to protect users from malicious links, manage credential strength, and secure sensitive data through robust encryption.

## 🚀 Features

- **🔍 Dangerous Link Scanner:** Cross-references URLs against known threat databases to identify phishing and malware risks.
- **🔑 Secure Password Generator:** Creates high-entropy, customizable passwords using cryptographically secure random numbers.
- **🔐 Data Encryption/Decryption:** Implements AES-256 bit encryption to safely lock and unlock text or files.

## 🛠️ Technical Stack

- **Language:** Python 3.x
- **Libraries:** 
  - `cryptography` (for AES implementation)
  - `requests` (for API-based link scanning)
  - `re` (for URL parsing)
- **Security Standards:** AES-256, SHA-256 hashing.

## 📥 Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd sentinel-tool
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## 📋 Usage

Run the main script to access the toolkit menu:

```bash
python main.py
```

### Module Examples:
- **Scanner:** Input any URL to check its reputation score.
- **Generator:** Choose length and character types (symbols, numbers, etc.).
- **Encryptor:** Input a string and a secret key to generate an encrypted hex string.

## ⚠️ Disclaimer

This tool is for **educational purposes only**. The developers are not responsible for any misuse. Always ensure you have permission before scanning third-party links or testing encryption on sensitive production data.

## 🤝 Contributing

Contributions are welcome! Please fork the repository and submit a pull request for any features or bug fixes.