# Triyaj Notu #003 — Files searched for passwords (PowerShell)

## Kimlik
- **Event:** Microsoft-Windows-PowerShell **Event ID 4104** (Script Block Logging)
- **Tarih – Saat:** 2026-12-21 ~14:47 (yerel)
- **Kaynak makine:** DESKTOP-S3KU8QP (ajan 001), UserID S-1-5-18 (SYSTEM)
- **Analist:** Elif
- **Wazuh seviyesi:** HIGH

## 1. Ne oldu? (sadece gerçekler)
Çalışan kod (`ScriptBlockText` alanından birebir):
```powershell
$f = Join-Path $env:TEMP ([IO.Path]::GetRandomFileName())
secedit /export /cfg $f
Get-Content $f | Select-String PasswordHistorySize
Remove-Item $f
```
Komut ne yapıyor:
- `secedit /export /cfg` → yerel güvenlik **politikasını** geçici dosyaya aktarır
- `Select-String PasswordHistorySize` → politikadaki "parola geçmişi boyutu" **ayarını** arar (parola DEĞİL, politika ayarı)
- `Remove-Item` → geçici dosyayı siler
→ Bu bir **güvenlik yapılandırma/uyumluluk taraması** (SCA tarzı), parola hırsızlığı değil.

## 2. ATT&CK eşlemesi
- Kuralın etiketi: **T1552.001 (Unsecured Credentials: Credentials in Files)**, Credential Access.
- **Gerçekte:** Teknik UYMUYOR. Komut parola aramıyor, parola POLİTİKASINI denetliyor.
  Kural, kod içindeki "Password" kelimesini görüp yanlış eşleme yapmış.

## 3. Gerçek mi, yanlış pozitif mi?
**YANLIŞ POZİTİF.** İki kat yanlış pozitif:
1. Kök neden muhtemelen bir uyumluluk aracı (Wazuh SCA) → araç gürültüsü.
2. Kuralın sınıflandırması da hatalı → politika denetimini kimlik hırsızlığı sanmış.
- Kanıt: komutun kendisi (secedit + PasswordHistorySize = politika denetimi).
- Parent'ı kesinleştirmek için PID 2176'nın Sysmon process-create olayı korele edilmeli.

## 4. Ne kadar ciddi? (seviye ≠ öncelik)
- **Seviye: HIGH** — kural öyle işaretledi (teknik gerçek olsaydı ciddi olurdu).
- **Öncelik: DÜŞÜK/Bilgilendirme** — komut zararsız bir politika denetimi.
- Ders: En tehlikeli FP türü. Yüksek seviyeli ama sahte; gerçek yüksek alarmı gizler.
  Ve kuralın başlığı ("parola arandı") olayı yanlış anlatıyor → ham kanıt okunmalı.

## 5. Sıradaki 3 adım
1. PID 2176'yı korele et, parent'ın SCA aracı olduğunu doğrula.
2. "secedit /export + PasswordHistorySize" kalıbını tuning ile bastır.
3. Bu kuralın başka hangi meşru politika denetimlerinde yanlış tetiklendiğini araştır.

## 6. Karar
**Kapat + Tuning** — araç kaynaklı ve kuralca yanlış sınıflandırılmış politika denetimi.

---
*NÖBETÇİ veri seti kaydı #003. İki ders: (1) yüksek seviye ≠ yüksek öncelik,
(2) kuralın başlığına değil, ham komuta güven.*
