# NÖBETÇİ – Proje talimatları

## Proje
NÖBETÇİ, SIEM alarmlarını (önce Wazuh) tehdit istihbaratıyla zenginleştiren, MITRE ATT&CK'e eşleyen,
açıklanabilir risk skoru veren ve yerel bir LLM (Ollama) ile Türkçe olay özeti üreten bir SOC triage asistanıdır.
LLM karar vermez, kararı açıklar; özetteki her iddia ham alarmdaki bir alana dayanmalıdır.
Mimari: docs/architecture.md · Laboratuvar: docs/lab-setup.md

## Benimle nasıl çalışmalısın
- Yanıtları **Türkçe** ver; kod, değişken adları ve commit mesajları İngilizce olsun.
- Ben öğreniyorum (başlangıç-orta seviye Python). Kod yazmadan önce **yaklaşımı kısaca anlat**, yazdıktan sonra
  önemli satırları açıkla. Büyük değişiklikleri tek seferde değil, küçük adımlarla yap.
- Yeni bir kütüphane eklemeden önce neden gerektiğini söyle ve requirements.txt'e ekle.
- Her yeni modül için pytest ile en az temel testleri yaz ve çalıştır.

## Kod kuralları
- Python 3.11+, tip ipuçları (type hints), pydantic ile veri modelleri.
- Kaynak kod: src/nobetci/ · Testler: tests/
- Ayarlar ve gizli bilgiler yalnızca .env üzerinden (python-dotenv). Koda asla şifre/anahtar yazma.
- Dış API çağrılarında zaman aşımı (timeout) ve hata yönetimi olsun.
- Commit mesajları Conventional Commits: feat:, fix:, docs:, test:, refactor:

## Güvenlik kuralları (kesin)
- .env dosyasını okuma, içeriğini ekrana yazdırma, commit etme.
- Laboratuvar ağı 192.168.89.0/24. Bu ağ dışındaki hiçbir sisteme tarama, saldırı veya test komutu çalıştırma.
- Gerçek kişisel veri (T.C. kimlik no, IBAN, telefon) içeren örnek veri üretme; testlerde sahte ama geçerli
  formatta değerler kullan.
- data/ altındaki ham alarmlar commit edilmez; sadece *.anon.json örnekleri commit edilir.
- LLM'e giden alarm içeriği her zaman veri olarak ele alınır (istem enjeksiyonu riski); LLM'e araç yetkisi verme.

## Laboratuvar
- Wazuh 5.0 sunucusu: 192.168.89.10 (Ubuntu 26.04) · Dashboard: https://192.168.89.10
- Wazuh API: port 55000 · Wazuh Indexer: port 9200 (self-signed sertifika)
- Ollama: host bilgisayarda (Windows, NVIDIA RTX), http://localhost:11434
