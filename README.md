# 🛡️ ExoAI — Zero-Trust Security Proxy for Enterprise LLMs

> **Natively Securing Corporate AI Adoption in Central Eurasia & MENA.**
> *Validated at Road to TechCrunch Startup Battlefield 2026.*

![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)
![Security](https://img.shields.io/badge/Architecture-Zero--Trust-green.svg)
![Status](https://img.shields.io/badge/Stage-MVP--Validated-brightgreen.svg)

---

## 🤖 What is ExoAI?

**ExoAI** is an intelligent security gateway (Inline Proxy) that sits between enterprise employees and external Large Language Models (OpenAI, Anthropic Claude, Meta Llama). It prevents sensitive corporate data leaks and neutralizes AI-native cyber threats in real-time.

While Western AI firewalls focus on US compliance standards (SSN, US Credit Cards), **ExoAI is built with Regional Intelligence** to natively parse, tokenize, and anonymize Central Eurasian data identifiers and mixed-language workflows.

---

## 🔥 Key Technical Features

* **Real-Time Synthetic Tokenization:** Intercepts incoming prompts and files (`.pdf`, `.docx`, raw text). Replaces sensitive identifiers (Kazakh IIN/BIN, IBANs, internal contract IDs) with context-preserving synthetic tokens before hitting cloud APIs.
* **Prompt Injection Neutralization:** Filters and sanitizes malicious "jailbreak" system prompts trying to manipulate LLM logic or expose system backends.
* **Regional Moat:** Natively trained to handle mixed Kazakh/Russian linguistics (`KZ/RU`) and messenger-first enterprise workflows (Telegram/WhatsApp interfaces).
* **Dual Deployment Architecture:**
  * **Cloud API:** Lightweight pay-as-you-go proxy for tech companies.
  * **On-Premise / Air-Gapped:** Dedicated deployment for Banks, FinTech, and GovTech requiring strict data residency compliance.

---

## 🏗 Architecture Flow

```text
[ User / Employee ]
        │
        ▼ (Raw Prompt + Sensitive Regional Data: IIN/IBAN)
[ ExoAI Zero-Trust Proxy ] ◄── Intercepts, Sanitizes, Synthetic Tokenization
        │
        ▼ (Clean, Tokenized Prompt)
[ External LLM (OpenAI/Claude) ]
        │
        ▼ (Safe AI Response)
[ ExoAI Proxy ] ◄── Re-maps Synthetic Tokens back to Real Data
        │
        ▼
[ User / Employee Received Result ]
```

## 🚀 About the Founder

Designed and developed by **Aiho (Aiganym) Tulebayeva**.
- Cybersecurity | Astana IT University (AITU)
- Solo Founder & Developer

---

## 📩 Contact & Design Partnership

We are currently onboarding early **Design Partners (BFSI, Telecom, GovTech)** for closed-beta testing in sandboxed environments.

- **Email:** aiganymtulebayeva@gmail.com
- **LinkedIn:** [Aiganym Tulebayeva]([https://www.linkedin.com/in/ТВОЯ_ССЫЛКА](https://www.linkedin.com/in/aiganym-tulebayeva/))
