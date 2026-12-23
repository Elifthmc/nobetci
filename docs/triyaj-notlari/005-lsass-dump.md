# Triyaj Notu #005 — LSASS bellek dökümü (comsvcs.dll MiniDump) ⭐

## Kimlik
- **Event:** Sysmon **Event ID 1** (Process Create)
- **Tarih – Saat:** 2026-12-23 ~20:18 (yerel)
- **Kaynak makine:** DESKTOP-S3KU8QP (ajan 001)
- **Analist:** Elif
- **Kaynak:** Atomic Red Team T1003.001 Test 2 (lab)
- **Wazuh seviyesi:** HIGH

## 1. Ne oldu? (sadece gerçekler)
- **Komut:** `rundll32.exe comsvcs.dll MiniDump 636 C:\Users\elift\...\Temp\lsass-comsvcs.dmp full`
- **Parent:** `powershell.exe`, komutu `(Get-Process lsass).id` içeriyor → LSASS hedeflenmiş.
- **Hedef PID 636 = LSASS** (kimlik bilgilerinin tutulduğu süreç).
- **Çıktı dökümü:** `C:\Users\elift\AppData\Local\Temp\lsass-comsvcs.dmp` → içinde kimlik bilgileri.
- **Kullanıcı:** elift, IntegrityLevel **High** (yükseltilmiş), Session 1 (etkileşimli).
- rundll32.exe gerçek sistem yolundan, PE meta verisi Microsoft ile eşleşiyor (maskeleme yok).

## 2. ATT&CK eşlemesi
- Teknik: **T1003.001 (OS Credential Dumping: LSASS Memory)**, taktik **Credential Access**.
- Not: Sysmon'un kendi `RuleName` etiketi yanlışlıkla T1083 demiş; Wazuh kuralı doğru (T1003.001).
  → Tek kaynağın sınıflandırmasına güvenme; burada Wazuh daha isabetli.

## 3. LOLBin — en önemli ders
`rundll32.exe` ve `comsvcs.dll` meşru Microsoft dosyaları (hash temiz, imza geçerli). Saldırgan
zararlı yazılım indirmedi; Windows'un yerleşik araçlarını kötüye kullandı ("Living Off the Land").
→ Binary masum, **komut** suç. Binary adına/hash'ine bakıp geçersen saldırıyı kaçırırsın.
Antivirüslerin LOLBin'leri sık kaçırmasının sebebi bu. **Komutu oku.**

## 4. Gerçek mi, yanlış pozitif mi?
**GERÇEK POZİTİF, net kötü niyetli.** Meşru bir yöneticinin LSASS belleğini dökmesi için
neredeyse hiç sebep yok. Komut, hedef (LSASS) ve çıktı dosyası birlikte kimlik hırsızlığını kanıtlıyor.
Lab'da bunu ben çalıştırdım; ama davranışın kendisi gerçek bir saldırıyla birebir aynı.

## 5. Ne kadar ciddi?
**KRİTİK.** İlk kez yüksek seviye = gerçek yüksek öncelik (önceki alarmların aksine).
- Teknik doğrudan kimlik hırsızlığı — "ele geçirmenin kalbi".
- Çalınan kimlikler yanal harekete ve tam ağ ele geçirmeye yol açabilir.
- Çıktı dökümü makinedeki tüm oturum açmış hesapların kimliklerini içeriyor.

## 6. Sıradaki adımlar (bu "izle/kapat" DEĞİL)
1. **Hemen yükselt** (L2 / olay müdahale ekibi).
2. **Makineyi ağdan izole et** (yanal hareketi engelle).
3. Bu makinedeki **tüm kimlikleri ele geçirildi say** — parolaları zorla sıfırla.
4. Döküm dosyasını güvenceye al; saldırganın giriş yolunu ve yanal hareketi araştır.

## 7. Karar
**YÜKSELT + İZOLE ET** — doğrulanmış kimlik hırsızlığı girişimi. Kritik olay.

---
*NÖBETÇİ veri seti kaydı #005 (en yüksek öncelikli örnek). Dersler: LOLBin (komutu oku,
binary'ye güvenme); yüksek seviye = gerçek yüksek öncelik; iki tespit katmanı çelişebilir.*
