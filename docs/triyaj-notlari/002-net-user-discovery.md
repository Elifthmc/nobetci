# Triyaj Notu #002 — Local accounts listed with net user

## Kimlik
- **Kural ID / Event:** acc862e3-… / Sysmon **Event ID 1** (Process Create)
- **Tarih – Saat:** 2026-12-21 ~14:48 (yerel)
- **Kaynak makine:** DESKTOP-S3KU8QP (ajan 001)
- **Analist:** Elif

## 1. Ne oldu? (sadece gerçekler)
- **Komut:** `net.exe` → `net user` (argümansız = yerel hesapları listele)
- **Parent process:** `wazuh-agent.exe` (`C:\Program Files (x86)\ossec-agent\`), NT AUTHORITY\SYSTEM
- **Binary yolu:** `C:\Windows\SysWOW64\net.exe` (gerçek sistem yolu)
- **PE meta verisi:** original_file_name = net.exe, company = Microsoft → maskeleme yok
- **Oturum:** TerminalSessionId 0 (servis/arka plan), IntegrityLevel System
- **outcome:** success

## 2. ATT&CK eşlemesi
- Teknik: **T1087.001 (Account Discovery: Local Account)**, taktik **Discovery**.
- Kaynak: hem Wazuh kuralı hem sysmon-modular `RuleName` etiketi.

## 3. Gerçek mi, yanlış pozitif mi?
**YANLIŞ POZİTİF.** Kanıt zinciri:
- Parent = wazuh-agent.exe → güvenlik aracının kendi envanter işi.
- net.exe gerçek sistem yolundan, PE meta verisi eşleşiyor → maskeleme yok.
- Oturum 0 → insan değil, servis.
- Komut argümansız `net user` → sadece listeleme (oluşturma/değiştirme değil).
- Not: Gerçek bir soruşturmada parent'ın da imzası/hash'i doğrulanmalı (process taklidi riski).

## 4. Ne kadar ciddi?
Yanlış pozitif → pratikte **Bilgilendirme**. Gerçek tehdit yok.

## 5. Sıradaki 3 adım
1. Aynı kalıbı tuning ile bastır: parent = wazuh-agent.exe ise bu alarmı üretme.
2. Başka makinelerde de aynı FP çıkıyor mu, kontrol et.
3. Wazuh'un hangi modülünün (syscollector/SCA) bunu tetiklediğini belgele.

## 6. Karar
**Kapat + Tuning** — araç kaynaklı gürültü; kalıcı istisna ile tekrarı önlenmeli.

---
*NÖBETÇİ veri seti kaydı #002. Ders: parent process = yanlış pozitifin anahtarı.*
