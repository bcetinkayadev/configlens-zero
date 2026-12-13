# ConfigLens Zero

**Ağ ve sunucu konfigürasyonları için tarayıcı içinde çalışan güvenlik inceleme aracı.** ConfigLens Zero; desteklenen konfigürasyon biçimlerini ayrıştırır, ortak TypeScript veri modeline dönüştürür, savunma odaklı kontroller çalıştırır, seçili kural gölgelenmelerini ve zone geçişlerini inceler, iki yapılandırmayı karşılaştırır ve rapor üretir. Konfigürasyon dosyaları uygulama sunucusuna yüklenmez.

> **Gizlilik sınırı:** Uygulamanın backend'i, veritabanı, analitik SDK'sı veya konfigürasyon yükleme endpoint'i yoktur. Service worker yalnızca çevrimdışı önbellek için aynı origin üzerindeki statik uygulama varlıklarını GET ile alır. Production CSP içindeki `connect-src 'none'` uygulama kaynaklı bağlantıları engeller. Barındırılan uygulama ilk açıldığında tarayıcı HTML/JS/CSS gibi statik dosyaları indirir; bu, konfigürasyon içeriğinin gönderildiği anlamına gelmez. Tam çevrimdışı kullanım için uygulamayı bir kez açıp ardından bağlantıyı kesebilirsiniz.

## Özellikler

- Parser, IP matematiği ve denetim motoru özel Web Worker üzerinde çalışır; kaynak görüntüleme, yerel baseline ve rapor biçimleme tarayıcı içinde kalır. Tekli ve çoklu dosya denetimi desteklenir (en fazla 10 dosya, dosya başına 20 MiB, toplam 60 MiB).
- FortiGate, MikroTik RouterOS, Cisco IOS/IOS-XE, Ruijie RGOS, pfSense/OPNsense XML ve Linux SSHD/iptables/UFW parser'ları.
- Genel yedek tarayıcı; yönetim servisleri, zayıf kriptografi, açık/şüpheli sırlar, wildcard izinleri ve SNMP işaretleri.
- WAN yönetim erişimi, SNMPv1/v2c, SSHv1, zayıf parola gösterimleri, riskli portlar, Any-to-Any, eksik loglama/NTP ve zayıf VPN algoritmaları.
- Matematiksel kural gölgelenmesi/tekrarı, seçili zone/VLAN ve DNAT geçişleri.
- Enterprise/Factory, Data Center, SMB/Office ve HomeLab profilleri; 0–100 skor ve kategori skorları.
- Önce/sonra drift karşılaştırması; yeni, çözülen ve değişmeyen bulgular.
- Yerel `localStorage` baseline/istisna kaydı, gerekçe ve son geçerlilik tarihi; JSON içe/dışa aktarma.
- İnceleme gerektiren marka odaklı CLI şablonları ve rollback notları. Komutlar uygulama tarafından çalıştırılmaz.
- Markdown, JSON, CSV, SARIF 2.1.0 ve yazdırılabilir/PDF raporu.
- Kaynak satır vurgusu, hassas veri maskeleme, EN/TR, koyu/açık tema ve PWA çevrimdışı önbelleği.

## Mimari

```mermaid
flowchart TD
  A[Yerel dosya veya yapıştırılan metin] --> B[Ana thread / UI]
  B -->|postMessage| C[Web Worker]
  C --> D[Vendor algılama]
  D --> E[Marka parser'ı]
  E --> F[NormalizedConfig]
  F --> G[Denetim kuralları]
  F --> H[Shadow analizi]
  F --> I[Zone / NAT analizi]
  F --> J[Drift motoru]
  G --> K[Skorlama ve düzeltme şablonları]
  H --> K
  I --> K
  J --> K
  K -->|sonuç| B
  B --> L[Yerel arayüz, baseline ve raporlar]
```

## Hızlı başlangıç

Gereksinimler: Node.js 20+ ve npm.

```bash
npm install
npm run dev
```

Vite'ın verdiği yerel adresi açın. Örneklerden birini seçin, bir veya birden çok yerel dosya yükleyin ya da metni yapıştırın. Çoklu seçim Worker içinde sırayla analiz edilir ve sonuç sekmelerinden incelenebilir. Ortam profilini seçip taramayı başlatın.

Üretim build'i ve önizleme:

```bash
npm run test
npm run build
npm run preview
```

React/Vite bağımlılıkları olmadan çekirdek TypeScript denetimi:

```bash
npm run typecheck:core
```

## Sıfır yükleme doğrulaması

1. Uygulamayı açın, DevTools → Network panelini temizleyin.
2. Demo veya yerel dosya ile tarama yapın ve rapor dışa aktarın.
3. Konfigürasyon dosyası, yapıştırılan metin, bulgu kanıtı veya rapor içeriği taşıyan bir ağ isteği olmadığını doğrulayın.
4. Daha katı kontrol için uygulamayı bir kez yükledikten sonra ağı kesin ve tekrar açın. Service worker daha önce önbelleğe aldığı statik varlıkları sunmalıdır.

Sıfır yükleme rozeti, tarayıcıdan **konfigürasyon içeriği gönderilmediğini** ifade eder; ilk ziyaret sırasında HTML, JavaScript ve CSS gibi uygulama varlıklarının sunucudan indirilmesi normaldir.

## Canlı demo

İlk başarılı yayın workflow'undan sonra canlı demo adresi GitHub deposunun **Settings → Pages** bölümünde görünür. Depo yayınlandığında bakım yapan kişi bu gerçek adresi README'ye eklemelidir; henüz yayımlanmamış bir demo adresi verilmez.

## GitHub Pages

1. Depoyu GitHub'a gönderin ve varsayılan branch'i `main` yapın (veya workflow filtrelerini değiştirin).
2. Settings → Pages bölümünde yayın kaynağı olarak **GitHub Actions** seçin.
3. `main` branch'ine push edin veya Deploy workflow'unu elle çalıştırın.

## Önemli sınırlamalar

Bu araç savunma amaçlı bir yapılandırma inceleme yardımcısıdır; sertifikasyon ürünü değildir. Her firmware sürümünün, tüm nesne referanslarının, yönlendirme tablolarının, örtük varsayılanların veya platforma özgü davranışların tamamını çıkarabildiğini iddia etmez. Parser kapsam tablosunu ve uyarıları kontrol edin. Üretilen CLI şablonlarını doğrudan yapıştırmayın; hedef sürümde doğrulayın, yedek alın, test ortamında deneyin ve değişiklik penceresi kullanın.

Uyumluluk etiketleri tematik referanslardır; resmi benchmark sertifikası veya tüm kontrol maddelerine uyum iddiası değildir. Sır tespitleri sezgiseldir. Değerler sunucuya gönderilmez; ancak maskeleme kapalıyken dışa aktarılan raporlar hassas konfigürasyon bilgisi içerebilir. Paylaşmadan önce raporları inceleyin.

## Doğrulama durumu

Bu çalışma ortamında tamamlanan kontroller ve bağımlılık gerektiren test/build adımları için [VERIFICATION.md](VERIFICATION.md) dosyasına bakın.

## Güvenlik ve lisans

Tehdit modeli ve bildirim süreci için [SECURITY.md](SECURITY.md), lisans için [LICENSE](LICENSE) dosyasına bakın. MIT lisansı.
