# Tasarım Notları — LLM Katmanı (Blok 2 deneyi)

## Deney (23 Aralık 2026)
Gerçek bir Wazuh alarmını (Windows Event 4720, yerel hesap oluşturma) yerel bir LLM'e
(llama3.1:8b, Ollama, **CPU modu**) verip Türkçe triyaj özeti ürettik. Aynı alarmla iki deneme:
- **Deneme 1:** ATT&CK eşlemesini modele bıraktık ("sen bul").
- **Deneme 2:** ATT&CK eşlemesini kesin bilgi olarak verdik.

## Bulgular

### 1. LLM sınıflandırırsa yanılıyor
Deneme 1'de model, T1136'yı "taktik" sandı ve tekniğin adını **"Lokal Erişim Oluşturma"**
diye uydurdu. Oysa doğru eşleme (T1136.001 Create Account: Local Account, taktik Persistence)
**zaten alarmın `rule.mitre` alanındaydı.**
→ **Karar:** Yapılandırılmış gerçekler (ATT&CK, IP, hash, kullanıcı) alarmdan **deterministik**
alınır. LLM'in işi sınıflandırmak değil, bu gerçekleri Türkçe **anlatmak**.

### 2. Gerçeği verince düzeldi
Deneme 2'de ATT&CK'i "aynen kullan, değiştirme" diyerek verdik; model birebir doğru yazdı.
→ Evidence-grounding ilkesinin doğrudan kanıtı.

### 3. LLM non-deterministik (tutarsız)
Aynı alarm, aynı model, iki çalıştırma, farklı kalite: Deneme 2'de "sıradaki 3 adım" bozuldu —
analistin yapması gereken eylemler yerine **olanların tekrarını** yazdı. Deneme 1'de ise adımlar
doğruydu (erişim kontrolü, yetki kontrolü, diğer hesaplar).
→ **Karar:** Çıktı sıkı bir **şemaya (JSON)** zorlanmalı; tek çalıştırmaya güvenilmez,
**çok alarmlı değerlendirme** şart.

### 4. İnce halüsinasyon
Deneme 2'de model "hesap aktif kullanılmaya başlandı" dedi; oysa **giriş (4624) kanıtı yoktu.**
Hesap oluşturuldu/etkinleştirildi/parola atandı — ama kullanıldığına dair veri yoktu.
→ **Karar:** **Doğrulayıcı katman** şart — çıktıdaki her iddia ham alarmdaki bir alana
dayanmalı; dayanmayan reddedilir veya "doğrulanamadı" işaretlenir.

## Ocak (MVP) için çıkarım
Asıl mühendislik modelin kendisi değil, **etrafındaki iskelet**:
- (a) Alarmdan yapılandırılmış gerçek çıkarma (deterministik)
- (b) Sıkı çıktı şeması (pydantic/JSON)
- (c) Kanıt doğrulayıcı (halüsinasyon reddi)
- (d) Çok alarmlı, tekrarlı değerlendirme (tutarlılık ölçümü)

## Donanım notu
Model GPU'da CUDA hatası verdi; **CPU modunda** sorunsuz çalıştı. NÖBETÇİ özel donanım
gerektirmiyor — "kurum içinde, sıradan sunucuda çalışır" iddiasını güçlendiren bir bulgu.
