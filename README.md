<div align="center">
  <img src="./assets/secure-vault-logo.svg" alt="SecureVault Logo" width="120" height="120" />
  <h1>SecureVault: Advanced OTP Authentication Engine</h1>
  <p>A production-grade, 100% dependency-free browser security vault featuring custom OTP algorithms, persistent locking, and elite glassmorphism UI.</p>

  <p>
    <img src="https://img.shields.io/badge/Vanilla-JS-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" alt="Vanilla JS" />
    <img src="https://img.shields.io/badge/No_Dependencies-Absolutely_Zero-282C34?style=for-the-badge" alt="No Dependencies" />
    <img src="https://img.shields.io/badge/CSS3-Glassmorphism-1572B6?style=for-the-badge&logo=css3&logoColor=white" alt="CSS3" />
    <img src="https://img.shields.io/badge/HTML5-Semantic-E34F26?style=for-the-badge&logo=html5&logoColor=white" alt="HTML5" />
  </p>
</div>

---

## 🔒 Overview

**SecureVault** is an advanced, strictly zero-dependency security engine and dashboard running entirely in the browser. It was built from the ground up to demonstrate high-level authentication security mechanisms without relying on external libraries or frameworks. 

The application architecture features our bespoke **Quantum-Inspired Entropy Cascade (Q-IEC) OTP generation**, aggressive state integrity validation, anti-replay systems, and an exponential brute-force lockdown guard, all wrapped inside a stunning, dynamic, Apple-tier glassmorphism UI.

## ✨ Key Features

### 🛡️ Core Security Engine
* **Quantum-Inspired Entropy Cascade (Q-IEC) Algorithm**: A bespoke, mathematically unique token generation engine.
  * *Browser DNA Mutation*: Dynamically integrates `hardwareConcurrency`, `colorDepth`, and `timezone` so tokens cannot be spoofed across different physical devices.
  * *Phase-Shift Multipliers*: Uses prime modulos bound to micro-millisecond tick rates (`performance.now()`).
  * *Golden Ratio Avalanche*: Injects the fractional part of Phi (`0x9E3779B9`) into consecutive XOR folds.
* **Dual Expiry Lifecycle**: 
  * Active tokens rotate exactly every **30 seconds**.
  * The entire master OTP session securely expires after **5 minutes**.
* **Anti-Replay Architecture**: Consumed tokens are hashed and strictly tracked; previously used OTPs are instantly rejected with penalty.
* **Brute-Force LockGuard**: Triggers a persistent **30-second system lockdown** after 3 consecutive failed attempts.
* **Persistent Session Recovery**: The active Vault session persists across page refreshes via secure, runtime token logic.
* **Zero-Trust Initialization**: If you refresh the page while taking the OTP challenge, the system aggressively drops state and forces a restart.

### 🕵️‍♂️ Advanced Monitoring
* **Security Telemetry**: Real-time logging of all events (successes, failures, locks, replays).
* **Integrity Validation**: LocalStorage is cryptographically signed using a browser environment fingerprint. Any manual tampering with the score or logs triggers a system-wide reset.
* **Dynamic Reputation Scoring**:
  * `+10` Successful verification
  * `-5` Failed attempt
  * `-3` OTP Token Expired
  * `-10` Replay Attack Detected
  * `-15` Account Lockdown
  * `+5` Proper System Logout
  * `-8` Idle Session Timeout

### 🎨 Elite Visual Design
* **Immersive Glassmorphism**: Stunning frosted-glass UI panels layered over a fluid, dynamic color-blob background (Blue, Purple, Pink, Teal).
* **Physics-based Animations**: Custom CSS physics for score deltas, alert shaking, and neon OTP countdown rings.
* **Bento Grid Layout**: A highly responsive, modular layout prioritizing clean data visualization.

---

## 🏗️ System Architecture

The codebase is engineered using modern, modular Vanilla JS classes:

| Module | Responsibility |
| :--- | :--- |
| `SecurityManager` | Handles system scoring, event telemetry arrays, and persistent `localStorage` integrity hashing. |
| `OTPVaultEngine`  | Houses the Quantum-Inspired Entropy Cascade (Q-IEC) algorithm, executing browser DNA mutation, prime phase-shifting, and dual lifecycles. |
| `LockGuard`       | Manages brute-force protections, storing failed attempt telemetry and triggering multi-tab locked states. |
| `SessionCore`     | Creates and tracks the 120-second dynamic Vault token, appending browser fingerprinting data for strict validation. |
| `ActivityMonitor` | Watches background DOM events (clicks, scrolls) to trigger the `60s` Idle Timeout defense. |
| `UIController`    | Handles all DOM manipulations, SVG ring drawing, CSS transitions, and feedback orchestration. |

---

## 🚀 Setup & Deployment

Because the engine requires **zero backend dependencies**, it can be deployed on any static hosting provider (e.g., Netlify, Vercel, GitHub Pages) instantly.

### Local Execution:
1. Clone this repository to your local machine.
2. Serve the directory using a local web server (e.g., `npx http-server`, Live Server, or Python's `http.server`).
   ```bash
   npx -y http-server . -p 8765
   ```
3. Open `http://127.0.0.1:8765` in any modern web browser.

---

## 🔍 How to Test Security Rules
1. **The Expiry Check**: Click "Initialize Sequence" and wait exactly 30 seconds. Watch the token physically change and a `-3` penalty apply.
2. **The Replay Check**: Note the current OTP. Wait for the 30-second timer to swap to a new OTP. Type in the *old* OTP and hit Authenticate. You will receive a Replay Attack penalty.
3. **The Brute-Force Check**: Type random numbers and fail the challenge 3 times. The Vault will enter a 30s hardware lock. Refresh the page—the lock will still be running!
4. **The Tamper Check**: Open DevTools > Application > Local Storage. Try manually changing your "score" to `999`. Refresh the page. The system will detect the corrupted integrity, wipe the storage, and log a Tamper Attempt!

---

<div align="center">
  <p><i>Engineered for Maximum Client-Side Hardening and Immersive UI Excellence</i></p>
</div>
