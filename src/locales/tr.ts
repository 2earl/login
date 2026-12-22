import type { Catalog } from '../i18n';

/**
 * Turkish (DESIGN §4.31). Keys are the English sentences exactly as the pages and emails write
 * them; see src/i18n.ts for markers (<0>…</0>, <0/>) and placeholders ({0}).
 *
 * Words: account → hesap, sign in → giriş yap, sign-in method → giriş yöntemi, passkey → geçiş
 * anahtarı, second factor → ikinci doğrulama adımı, authenticator app → doğrulama uygulaması,
 * recovery code → kurtarma kodu, organization → kurum, owner → sahip, admin → yönetici,
 * auditor → denetçi, member → üye, app → uygulama, connected app → bağlı uygulama,
 * single sign-on → çoklu oturum açma (SSO), directory sync → dizin eşitlemesi, managed → yönetilen.
 */
export const tr: Catalog = {
  months: [
    'Ocak',
    'Şubat',
    'Mart',
    'Nisan',
    'Mayıs',
    'Haziran',
    'Temmuz',
    'Ağustos',
    'Eylül',
    'Ekim',
    'Kasım',
    'Aralık',
  ],
  monthsShort: ['Oca', 'Şub', 'Mar', 'Nis', 'May', 'Haz', 'Tem', 'Ağu', 'Eyl', 'Eki', 'Kas', 'Ara'],
  messages: {
    // Test accounts for app reviewers (DESIGN §4.42).
    'Test account made.': 'Test hesabı oluşturuldu.',
    'Test account made': 'Test hesabı oluşturuldu',
    'Test account password changed': 'Test hesabının parolası değiştirildi',
    'Test account deleted': 'Test hesabı silindi',
    'Test account deleted, with its data in every 2earl service.':
      'Test hesabı, tüm 2earl hizmetlerindeki verileriyle birlikte silindi.',
    'Test accounts for app reviewers <0>{0}</0>':
      'Uygulama incelemecileri için test hesapları <0>{0}</0>',
    'For OpenAI, Anthropic and Google, whose reviewers sign in to a demo account. A test account signs in at <0/> with a username and password, never with a second factor, and can’t be staff or join an organization. Delete it when the review is over: its data goes with it.':
      'İncelemecileri bir deneme hesabıyla giriş yapan OpenAI, Anthropic ve Google için. Test hesabı <0/> adresinde kullanıcı adı ve parolayla, hiçbir zaman ikinci doğrulama adımı olmadan giriş yapar; ekipte yer alamaz ve bir kuruma katılamaz. İnceleme bitince silin: verileri de onunla birlikte silinir.',
    'Copy the password now: it isn’t shown again.':
      'Parolayı şimdi kopyalayın: bir daha gösterilmez.',
    'Who it’s for': 'Kimin için',
    'Who it’s for, e.g. OpenAI review': 'Kimin için, ör. OpenAI review',
    'Make a test account': 'Test hesabı oluştur',
    'No test accounts.': 'Test hesabı yok.',
    'Not used yet': 'Henüz kullanılmadı',
    Used: 'Kullanıldı',
    Locked: 'Kilitli',
    'Made {0}': '{0} tarihinde oluşturuldu',
    'Last sign-in {0}': 'Son giriş {0}',
    'Username <0>{0}</0>': 'Kullanıcı adı <0>{0}</0>',
    'New password': 'Yeni parola',
    'New password made. The old one no longer works.':
      'Yeni parola oluşturuldu. Eskisi artık çalışmıyor.',
    'A test account with that name already exists. Choose another name.':
      'Bu adla bir test hesabı zaten var. Başka bir ad seçin.',
    'Name it with at least three letters or digits, e.g. “OpenAI review”.':
      'En az üç harf ya da rakamla adlandırın, ör. “OpenAI review”.',
    'The test account couldn’t be deleted. Try again.': 'Test hesabı silinemedi. Yeniden deneyin.',
    'Sign in with a test account': 'Test hesabıyla giriş yapın',
    'For app reviewers who were given a test account by 2earl.':
      '2earl’ün test hesabı verdiği uygulama incelemecileri için.',
    Username: 'Kullanıcı adı',
    Password: 'Parola',
    'Everyone else signs in with Google, a code by email or a passkey. 2earl never asks you to make a password.':
      'Diğer herkes Google, e-postayla gelen bir kod ya da geçiş anahtarıyla giriş yapar. 2earl sizden hiçbir zaman parola oluşturmanızı istemez.',
    'Other ways to sign in': 'Diğer giriş yolları',
    'App reviewers: sign in with a test account':
      'Uygulama incelemecileri: test hesabıyla giriş yapın',
    'Sign in with your test account’s password': 'Test hesabınızın parolasıyla giriş yapın',
    'That username and password don’t match a test account.':
      'Bu kullanıcı adı ve parola bir test hesabıyla eşleşmiyor.',
    'This test account is locked for 15 minutes after too many wrong passwords. Try again later.':
      'Çok fazla yanlış paroladan sonra bu test hesabı 15 dakikalığına kilitlendi. Daha sonra yeniden deneyin.',
    'Sign in with the test account you’re already using.':
      'Zaten kullandığınız test hesabıyla giriş yapın.',
    'This test account is suspended.': 'Bu test hesabı askıya alındı.',
    'Not for test accounts': 'Test hesapları için değil',
    'A test account can’t have a second factor: app reviewers must be able to sign in with only its password.':
      'Test hesabının ikinci doğrulama adımı olamaz: uygulama incelemecileri yalnızca parolasıyla giriş yapabilmeli.',
    'Your browser chooses where it’s saved: iCloud Keychain in Safari, usually Google Password Manager in Chrome. The list shows where each passkey is.':
      'Nereye kaydedileceğini tarayıcınız seçer: Safari’de iCloud Anahtar Zinciri, Chrome’da genellikle Google Şifre Yöneticisi. Her geçiş anahtarının nerede olduğu listede görünür.',
    'Use another passkey or a phone': 'Başka bir geçiş anahtarı ya da telefon kullan',
    'Use another way': 'Başka bir yol kullan',
    'iCloud Keychain': 'iCloud Anahtar Zinciri',
    'Google Password Manager': 'Google Şifre Yöneticisi',
    'Windows Hello': 'Windows Hello',
    'Created <0/>': 'Oluşturulma: <0/>',
    'You joined <0/>': 'Katılma tarihiniz: <0/>',
    'Two-step sign-in required': 'İki adımlı giriş zorunlu',
    '2earl team · <0/>': '2earl ekibi · <0/>',
    'Some of your organizations have the same name. Tell them apart by their ID, domains, services and the date they were created.':
      'Kurumlarınızdan bazılarının adı aynı. Onları kimliklerinden, alan adlarından, hizmetlerinden ve oluşturulma tarihlerinden ayırt edin.',
    '1 organization. Open one to see its members and setup. Suspending one freezes it: members can only leave, and 2earl services stop seeing it.':
      '1 kurum. Üyelerini ve kurulumunu görmek için açın. Askıya almak kurumu dondurur: üyeler yalnızca ayrılabilir ve 2earl hizmetleri onu artık görmez.',
    '1 to 100 (default 100)': '1 ile 100 arası (varsayılan 100)',
    '2earl MCP gateway ({0})': '2earl MCP ağ geçidi ({0})',
    '2earl invited you to set up your organization on 2earl. You’ll be its owner: you add the people who run it with you (admins) and everyone else, and connect your company’s sign-in and directory when you’re ready.':
      '2earl sizi 2earl’de kurumunuzu kurmaya davet etti. Kurumun sahibi siz olacaksınız: onu sizinle birlikte yönetecek kişileri (yöneticiler) ve diğer herkesi siz eklersiniz; hazır olduğunuzda şirketinizin giriş hizmetini ve dizinini bağlarsınız.',
    '2earl invited you to set up “{0}” on 2earl. You’ll be its owner: you add the people who run it with you (admins) and everyone else, and connect your company’s sign-in and directory when you’re ready.':
      '2earl sizi 2earl’de “{0}” kurumunu kurmaya davet etti. Kurumun sahibi siz olacaksınız: onu sizinle birlikte yönetecek kişileri (yöneticiler) ve diğer herkesi siz eklersiniz; hazır olduğunuzda şirketinizin giriş hizmetini ve dizinini bağlarsınız.',
    '2earl invited you. The invitation works until {0}.':
      '2earl sizi davet etti. Davet {0} tarihine kadar geçerli.',
    '2earl invited {0} to set up an organization. You’ll be its owner: you add the admins who help you run it, and everyone else, and connect your company’s sign-in and directory when you’re ready.':
      '2earl, {0} adresini bir kurum kurmaya davet etti. Kurumun sahibi siz olacaksınız: onu yönetmenize yardım edecek yöneticileri ve diğer herkesi siz eklersiniz; hazır olduğunuzda şirketinizin giriş hizmetini ve dizinini bağlarsınız.',
    '2earl invites the person who will run an organization. They get an email, sign in with that address and name the organization; they then add the admins and members.':
      '2earl, bir kurumu yönetecek kişiyi davet eder. O kişi bir e-posta alır, o adresle giriş yapar ve kuruma bir ad verir; ardından yöneticileri ve üyeleri ekler.',
    '2earl requires a second factor, so your only one can’t be removed. Add another first.':
      '2earl ikinci bir doğrulama adımı gerektirir, bu yüzden tek adımınız kaldırılamaz. Önce bir tane daha ekleyin.',
    '2earl requires a second factor. Add another one before removing this one.':
      '2earl ikinci bir doğrulama adımı gerektirir. Bunu kaldırmadan önce bir tane daha ekleyin.',
    '2earl requires a second factor. Add one to continue to your account.':
      '2earl ikinci bir doğrulama adımı gerektirir. Hesabınıza devam etmek için bir tane ekleyin.',
    '2earl support signed your account out on every device, usually because you asked for help with a lost or shared device. Connected apps lost access too.':
      '2earl destek ekibi, genellikle kaybolan veya paylaşılan bir cihaz için yardım istediğiniz için, hesabınızın tüm cihazlardaki oturumlarını kapattı. Bağlı uygulamaların erişimi de sona erdi.',
    '2earl support signed your account out on every device.':
      '2earl destek ekibi hesabınızın tüm cihazlardaki oturumlarını kapattı.',
    '2earl took new SAML signing certificates from your identity provider’s metadata URL in “{0}”.':
      '2earl, “{0}” kurumunda kimlik sağlayıcınızın meta veri adresinden yeni SAML imzalama sertifikaları aldı.',
    '2earl took new SAML signing certificates from your identity provider’s metadata URL.':
      '2earl, kimlik sağlayıcınızın meta veri adresinden yeni SAML imzalama sertifikaları aldı.',
    '7 days (2earl’s default)': '7 gün (2earl varsayılanı)',
    '<0/> from the previous page: events after it': 'Önceki sayfadaki <0/>: ondan sonraki olaylar',
    '<0/>, <1/> or <2/>': '<0/>, <1/> veya <2/>',
    '<0>Access:</0> a <1>read</1> key reads; a <2>read and write</2> key also changes members.':
      '<0>Erişim:</0> <1>okuma</1> anahtarı yalnızca okur; <2>okuma ve yazma</2> anahtarı üyeleri de değiştirir.',
    '<0>Admins</0> run 2earl: users, sign-up, organizations and their invitations, apps. They can’t give or take staff roles or act on other staff. <1>Support</1> helps people and organizations: sees users, organizations and the security log, signs a person out everywhere, sends a waiting organization invitation again. Only you, the owner, change who is staff. Staff need a second factor.':
      '<0>Yöneticiler</0> 2earl’ü yürütür: kullanıcılar, kayıt, kurumlar ve davetleri, uygulamalar. Ekip rolleri veremez, geri alamaz ve diğer ekip üyeleri üzerinde işlem yapamazlar. <1>Destek</1> kişilere ve kurumlara yardım eder: kullanıcıları, kurumları ve güvenlik kaydını görür, birinin tüm oturumlarını kapatır, bekleyen bir kurum davetini yeniden gönderir. Ekipte kimin olacağını yalnızca siz, sahip olarak değiştirirsiniz. Ekip üyelerinin ikinci bir doğrulama adımı olmalıdır.',
    '<0>By invitation.</0> New accounts need an invitation below. Accounts that already exist keep working.':
      '<0>Davetle.</0> Yeni hesaplar için aşağıdan bir davet gerekir. Mevcut hesaplar çalışmaya devam eder.',
    '<0>Changes are pushed</0> by the audit stream (Activity → Stream), not by polling.':
      '<0>Değişiklikler</0> sorgulamayla değil, denetim akışıyla (Etkinlik → Akış) gönderilir.',
    '<0>Copy the secret now.</0> It isn’t stored and won’t be shown again.':
      '<0>Sırrı şimdi kopyalayın.</0> Saklanmaz ve bir daha gösterilmez.',
    '<0>Filters:</0> <1/>, <2/> (users); <3/>, <4/> (groups). <5/> on groups.':
      '<0>Filtreler:</0> <1/>, <2/> (kullanıcılar); <3/>, <4/> (gruplar). Gruplarda <5/>.',
    '<0>Format:</0> JSON. Lists are <1/>. Errors are <2/> with a 4xx status.':
      '<0>Biçim:</0> JSON. Listeler <1/> biçimindedir. Hatalar 4xx durum koduyla <2/> biçimindedir.',
    '<0>Limits:</0> up to 5 keys per organization; requests are rate-limited per network address (<1/>).':
      '<0>Sınırlar:</0> kurum başına en fazla 5 anahtar; istekler ağ adresi başına sınırlanır (<1/>).',
    '<0>Not supported:</0> bulk, sorting, ETags, soft delete.':
      '<0>Desteklenmez:</0> toplu işlemler, sıralama, ETag’ler, geçici silme.',
    '<0>Owners:</0> the API never acts on them. Change owners in 2earl.':
      '<0>Sahipler:</0> API onlar üzerinde asla işlem yapmaz. Sahipleri 2earl’de değiştirin.',
    '<0>Resources:</0> <1/> and <2/>: create, read, list, replace, patch, delete. <3/> takes the shapes Entra ID and Okta send, operation names in any case.':
      '<0>Kaynaklar:</0> <1/> ve <2/>: oluşturma, okuma, listeleme, değiştirme, yamalama, silme. <3/>, Entra ID ve Okta’nın gönderdiği biçimleri ve her büyüklükte işlem adlarını kabul eder.',
    '<0>Your new key.</0> Copy it now: it isn’t shown again.':
      '<0>Yeni anahtarınız.</0> Şimdi kopyalayın: bir daha gösterilmez.',
    '<0>Your new token.</0> Copy it into your directory now: it isn’t shown again.':
      '<0>Yeni token’ınız.</0> Şimdi dizininize kopyalayın: bir daha gösterilmez.',
    '<0>Your signing secret.</0> Put it in your receiving endpoint now: it isn’t shown again.':
      '<0>İmzalama sırrınız.</0> Şimdi alıcı uç noktanıza ekleyin: bir daha gösterilmez.',
    'A 2earl account': 'Bir 2earl hesabı',
    'A Google account can sign in to one 2earl account only. Nothing was changed':
      'Bir Google hesabı yalnızca bir 2earl hesabına giriş yapabilir. Hiçbir şey değiştirilmedi',
    'A Google account can sign in to one 2earl account only. Nothing was changed.':
      'Bir Google hesabı yalnızca bir 2earl hesabına giriş yapabilir. Hiçbir şey değiştirilmedi.',
    'A code by email': 'E-postayla kod',
    "A managed account can't sign in; sessions and app access end. <0/> otherwise":
      'Yönetilen hesap giriş yapamaz; oturumlar ve uygulama erişimi sona erer. Aksi halde <0/>',
    'A passkey': 'Geçiş anahtarı',
    'A passkey now protects your 2earl account.':
      '2earl hesabınızı artık bir geçiş anahtarı koruyor.',
    'A passkey now protects your account.': 'Hesabınızı artık bir geçiş anahtarı koruyor.',
    'A second factor was added': 'İkinci bir doğrulama adımı eklendi',
    'A second factor was added to your 2earl account':
      '2earl hesabınıza ikinci bir doğrulama adımı eklendi',
    'A second factor was removed': 'Bir doğrulama adımı kaldırıldı',
    'A second factor was removed from your 2earl account':
      '2earl hesabınızdan bir doğrulama adımı kaldırıldı',
    'A security setting changed': 'Bir güvenlik ayarı değişti',
    'A sign-in method was added': 'Bir giriş yöntemi eklendi',
    'A sign-in method was added to your 2earl account':
      '2earl hesabınıza bir giriş yöntemi eklendi',
    'A sign-in method was removed': 'Bir giriş yöntemi kaldırıldı',
    'A sign-in method was removed from your 2earl account':
      '2earl hesabınızdan bir giriş yöntemi kaldırıldı',
    'API keys': 'API anahtarları',
    'API reference': 'API başvurusu',
    Access: 'Erişim',
    'Access for your connected app': 'Bağlı uygulamanızın erişimi',
    'Access will be sent to an app on your own computer. Continue only if you just started signing in from that app':
      'Erişim kendi bilgisayarınızdaki bir uygulamaya gönderilecek. Yalnızca o uygulamadan girişi az önce başlattıysanız devam edin',
    'Access will be sent to an app on your own computer. Continue only if you just started signing in from that app.':
      'Erişim kendi bilgisayarınızdaki bir uygulamaya gönderilecek. Yalnızca o uygulamadan girişi az önce başlattıysanız devam edin.',
    Account: 'Hesap',
    'Account became managed': 'Hesap yönetilen oldu',
    'Account created': 'Hesap oluşturuldu',
    'Account deactivated. It can’t sign in, and its apps lost access':
      'Hesap devre dışı bırakıldı. Giriş yapamaz ve uygulamaları erişimini kaybetti',
    'Account deactivated. It can’t sign in, and its apps lost access.':
      'Hesap devre dışı bırakıldı. Giriş yapamaz ve uygulamaları erişimini kaybetti.',
    'Account deleted': 'Hesap silindi',
    'Account deleted, in every 2earl service': 'Hesap her 2earl hizmetinde silindi',
    'Account deleted, in every 2earl service.': 'Hesap her 2earl hizmetinde silindi.',
    'Account deleted.': 'Hesap silindi.',
    'Account deletion started': 'Hesap silme başladı',
    'Account deletion stopped': 'Hesap silme durdu',
    'Account kept personal': 'Hesap kişisel tutuldu',
    'Account reactivated. It can sign in again':
      'Hesap yeniden etkinleştirildi. Yeniden giriş yapabilir',
    'Account reactivated. It can sign in again.':
      'Hesap yeniden etkinleştirildi. Yeniden giriş yapabilir.',
    'Account: 2earl. Type: time-based. Six digits, every 30 seconds.':
      'Hesap: 2earl. Tür: zamana dayalı. Her 30 saniyede bir altı haneli kod.',
    Accounts: 'Hesaplar',
    'Accounts at the domain are managed now. People who already had one choose at their next sign-in':
      'Alan adındaki hesaplar artık yönetiliyor. Zaten hesabı olanlar bir sonraki girişlerinde seçim yapar',
    'Accounts at the domain are managed now. People who already had one choose at their next sign-in.':
      'Alan adındaki hesaplar artık yönetiliyor. Zaten hesabı olanlar bir sonraki girişlerinde seçim yapar.',
    'Accounts at the domain become your organization’s to deactivate and delete.':
      'Alan adındaki hesapları kurumunuz devre dışı bırakabilir ve silebilir.',
    'Accounts at {0} sign in through their organization’s single sign-on.':
      '{0} adresindeki hesaplar kurumlarının çoklu oturum açma hizmetiyle giriş yapar.',
    'Accounts managed': 'Hesaplar yönetiliyor',
    'Active now': 'Şu an etkin',
    'Active {0} day ago': '{0} gün önce etkin',
    'Active {0} days ago': '{0} gün önce etkin',
    'Active {0} hour ago': '{0} saat önce etkin',
    'Active {0} hours ago': '{0} saat önce etkin',
    'Active {0} minutes ago': '{0} dakika önce etkin',
    Activity: 'Etkinlik',
    'Add Google': 'Google ekle',
    'Add a passkey': 'Geçiş anahtarı ekle',
    'Add a passkey or an authenticator app as a second factor. Then nobody can use your account with your email alone.':
      'İkinci doğrulama adımı olarak bir geçiş anahtarı veya doğrulama uygulaması ekleyin. Böylece kimse hesabınızı yalnızca e-postanızla kullanamaz.',
    'Add a second factor': 'İkinci doğrulama adımı ekle',
    'Add a second factor to your own account first. Owners can still sign in without single sign-on, so their accounts need one.':
      'Önce kendi hesabınıza ikinci bir doğrulama adımı ekleyin. Sahipler çoklu oturum açma olmadan da giriş yapabildiği için hesaplarının buna ihtiyacı var.',
    'Add an email address': 'E-posta adresi ekle',
    'Add another way to sign in first, then remove the address.':
      'Önce başka bir giriş yolu ekleyin, sonra adresi kaldırın.',
    'Add domain': 'Alan adı ekle',
    'Add this TXT record to the domain’s DNS, then check:':
      'Bu TXT kaydını alan adının DNS’ine ekleyin, ardından denetleyin:',
    'Add this address': 'Bu adresi ekle',
    'Add this address in the same browser': 'Bu adresi aynı tarayıcıda ekleyin',
    'Add to staff': 'Ekibe ekle',
    'Added a second factor': 'İkinci doğrulama adımı ekledi',
    'Added a way to sign in': 'Bir giriş yolu ekledi',
    'Added {0}': '{0} tarihinde eklendi',
    'Adding a passkey needs JavaScript.': 'Geçiş anahtarı eklemek için JavaScript gerekir.',
    'Adding or removing a factor asks for your second factor again if you last used it more than 5 minutes ago.':
      'Bir doğrulama adımı eklemek veya kaldırmak, ikinci adımınızı en son 5 dakikadan önce kullandıysanız onu yeniden ister.',
    Admin: 'Yönetici',
    'Admin actions': 'Yönetici işlemleri',
    'Admin needs a second factor': 'Yönetim için ikinci bir doğrulama adımı gerekir',
    'Admins can invite people, remove members and admins, and change their roles. Everyone here sees each member’s name and email address.':
      'Yöneticiler kişileri davet edebilir, üyeleri ve yöneticileri çıkarabilir ve rollerini değiştirebilir. Buradaki herkes her üyenin adını ve e-posta adresini görür.',
    'After signing in with Google, you confirm it’s you with something only you have. Someone who gets into your Google account still can’t get into 2earl.':
      'Google ile giriş yaptıktan sonra, yalnızca sizde olan bir şeyle kimliğinizi doğrularsınız. Google hesabınıza giren biri yine de 2earl’e giremez.',
    'All events': 'Tüm olaylar',
    Allow: 'İzin ver',
    'Allow <0>{0}</0> to use your 2earl account?': '<0>{0}</0> 2earl hesabınızı kullanabilsin mi?',
    'Allow another app': 'Başka bir uygulamaya izin ver',
    'Allow at least one way to sign in, or turn on single sign-on first.':
      'En az bir giriş yoluna izin verin ya da önce çoklu oturum açmayı açın.',
    'Allow {0}?': '{0} için izin verilsin mi?',
    Allowed: 'İzin verildi',
    'Allowed an app': 'Bir uygulamaya izin verdi',
    'Allowed networks': 'İzin verilen ağlar',
    'Allowed on {0}': '{0} tarihinde izin verildi',
    'Allowed {0}': '{0} uygulamasına izin verdi',
    'An account can be in 50 organizations. Leave one, then open the invitation again':
      'Bir hesap 50 kurumda olabilir. Birinden ayrılın, ardından daveti yeniden açın',
    'An account can be in 50 organizations. Leave one, then open the invitation again.':
      'Bir hesap 50 kurumda olabilir. Birinden ayrılın, ardından daveti yeniden açın.',
    'An account that signs in with Google uses this address. Continue with Google, then add email sign-in on your account page if you like.':
      'Bu adresi Google ile giriş yapan bir hesap kullanıyor. Google ile devam edin; isterseniz ardından hesap sayfanızda e-postayla girişi ekleyin.',
    'An account that signs in with an email code uses this address. Sign in with email, then add Google on your account page, so both work.':
      'Bu adresi e-posta koduyla giriş yapan bir hesap kullanıyor. E-postayla giriş yapın, ardından ikisi de çalışsın diye hesap sayfanızda Google’ı ekleyin.',
    'An address can sign in to one 2earl account only. Nothing was changed.':
      'Bir adres yalnızca bir 2earl hesabına giriş yapabilir. Hiçbir şey değiştirilmedi.',
    'An app can now act for you': 'Bir uygulama artık sizin adınıza işlem yapabilir',
    'An authenticator app no longer protects your 2earl account.':
      '2earl hesabınızı artık bir doğrulama uygulaması korumuyor.',
    'An authenticator app no longer protects your account.':
      'Hesabınızı artık bir doğrulama uygulaması korumuyor.',
    'An authenticator app now protects your 2earl account.':
      '2earl hesabınızı artık bir doğrulama uygulaması koruyor.',
    'An authenticator app now protects your account.':
      'Hesabınızı artık bir doğrulama uygulaması koruyor.',
    'An invitation names a Google account’s address, or an address that signs in with email codes. At the first Google sign-in it is pinned to that Google account. Withdrawing one doesn’t sign anyone out; suspend the user for that.':
      'Bir davet, bir Google hesabının adresini ya da e-posta koduyla giriş yapan bir adresi belirtir. İlk Google girişinde o Google hesabına sabitlenir. Daveti geri almak kimsenin oturumunu kapatmaz; bunun için kullanıcıyı askıya alın.',
    'An organization can allow up to 200 apps': 'Bir kurum en fazla 200 uygulamaya izin verebilir',
    'An organization can allow up to 200 apps.':
      'Bir kurum en fazla 200 uygulamaya izin verebilir.',
    'An organization can have up to 10 domains': 'Bir kurumun en fazla 10 alan adı olabilir',
    'An organization can have up to 10 domains.': 'Bir kurumun en fazla 10 alan adı olabilir.',
    'An organization can have up to 5 keys. Revoke one first':
      'Bir kurumun en fazla 5 anahtarı olabilir. Önce birini iptal edin',
    'An organization can have up to 5 keys. Revoke one first.':
      'Bir kurumun en fazla 5 anahtarı olabilir. Önce birini iptal edin.',
    'An owner of the organization?': 'Kurumun sahiplerinden biri misiniz?',
    'Another organization already manages your account, so this address can only be removed from it':
      'Hesabınızı zaten başka bir kurum yönettiği için bu adres yalnızca hesaptan kaldırılabilir',
    'Another organization already manages your account, so this address can only be removed from it.':
      'Hesabınızı zaten başka bir kurum yönettiği için bu adres yalnızca hesaptan kaldırılabilir.',
    'Another organization has already verified this domain.':
      'Bu alan adını başka bir kurum zaten doğruladı.',
    App: 'Uygulama',
    'App access': 'Uygulama erişimi',
    'App access refused': 'Uygulama erişimi reddedildi',
    'App allowed': 'Uygulamaya izin verildi',
    'App allowed (remembered)': 'Uygulamaya izin verildi (hatırlanan)',
    'App can now act for you': 'Uygulama artık sizin adınıza işlem yapabilir',
    'App deleted and its access revoked': 'Uygulama silindi ve erişimi iptal edildi',
    'App deleted and its access revoked.': 'Uygulama silindi ve erişimi iptal edildi.',
    'App disconnected': 'Uygulama bağlantısı kesildi',
    'App marked as verified': 'Uygulama doğrulanmış olarak işaretlendi',
    'App marked as verified.': 'Uygulama doğrulanmış olarak işaretlendi.',
    'App marked verified': 'Uygulama doğrulanmış olarak işaretlendi',
    'App name': 'Uygulama adı',
    'App refused by the user': 'Uygulama kullanıcı tarafından reddedildi',
    'App registered': 'Uygulama kaydedildi',
    'App registered. Its client ID is {0}.': 'Uygulama kaydedildi. İstemci kimliği {0}.',
    'App removed': 'Uygulama kaldırıldı',
    'App removed. Its access ends within 15 minutes':
      'Uygulama kaldırıldı. Erişimi 15 dakika içinde sona erer',
    'App removed. Its access ends within 15 minutes.':
      'Uygulama kaldırıldı. Erişimi 15 dakika içinde sona erer.',
    'App unmarked': 'Uygulama işareti kaldırıldı',
    'Approval pages work once, for ten minutes, in the browser that opened them. Return to the app and connect again.':
      'Onay sayfaları, onları açan tarayıcıda bir kez ve on dakika boyunca çalışır. Uygulamaya dönün ve yeniden bağlanın.',
    'Approval stopped': 'Onay durduruldu',
    Apps: 'Uygulamalar',
    'Apps you allowed to act for you. Disconnecting one ends its access within about a minute.':
      'Sizin adınıza işlem yapmasına izin verdiğiniz uygulamalar. Birinin bağlantısını kesmek erişimini yaklaşık bir dakika içinde sona erdirir.',
    'Apps you used before need to be connected again.':
      'Daha önce kullandığınız uygulamaların yeniden bağlanması gerekir.',
    'At a domain the organization manages, provisioning creates the 2earl account; <0/> deactivates it; <1/> deactivates it at once and deletes it 30 days later unless it is reactivated first. Groups can be marked admins or auditors on <2>Domains &amp; SSO</2>: their members get that role.':
      'Kurumun yönettiği bir alan adında hesap açma işlemi 2earl hesabını oluşturur; <0/> hesabı devre dışı bırakır; <1/> hesabı hemen devre dışı bırakır ve daha önce yeniden etkinleştirilmezse 30 gün sonra siler. Gruplar <2>Alan adları ve SSO</2> sayfasında yönetici veya denetçi olarak işaretlenebilir: üyeleri o rolü alır.',
    'At a glance': 'Özet',
    Auditor: 'Denetçi',
    'Auditor (read-only)': 'Denetçi (salt okunur)',
    'Auditors see the members and the activity, and can download it, but can’t change anything. Everyone here sees each member’s name and email address.':
      'Denetçiler üyeleri ve etkinliği görür ve indirebilir, ama hiçbir şeyi değiştiremez. Buradaki herkes her üyenin adını ve e-posta adresini görür.',
    Authentication: 'Kimlik doğrulama',
    'Authentication:': 'Kimlik doğrulama:',
    'Authenticator app': 'Doğrulama uygulaması',
    'Available once you manage the accounts at a domain (step 2 above).':
      'Bir alan adındaki hesapları yönetmeye başladığınızda kullanılabilir (yukarıdaki 2. adım).',
    'Available once you manage the accounts at a domain (step 2 above). This is what you’ll set:':
      'Bir alan adındaki hesapları yönetmeye başladığınızda kullanılabilir (yukarıdaki 2. adım). Ayarlayacaklarınız:',
    'Back to sign-in': 'Girişe dön',
    'Back to your account': 'Hesabınıza dönün',
    'Back to your organizations': 'Kurumlarınıza dönün',
    'Backup server': 'Yedek sunucu',
    'Base URL': 'Temel URL',
    'Base URL:': 'Temel URL:',
    'Bearer token (below)': 'Bearer token (aşağıda)',
    'Became owner (previous owner deleted)': 'Sahip oldu (önceki sahip silindi)',
    Body: 'Gövde',
    By: 'Yapan',
    'By continuing, you agree to the <0>Terms of service</0> and acknowledge the <1>Privacy policy</1>.':
      'Devam ederek <0>Kullanım koşullarını</0> kabul etmiş ve <1>Gizlilik politikasını</1> okumuş olursunuz.',
    Cancel: 'İptal',
    'Can’t scan it? Enter the key instead': 'Tarayamıyor musunuz? Bunun yerine anahtarı girin',
    Change: 'Değiştir',
    'Change name': 'Adı değiştir',
    'Changes the role. <0/> when the directory decides it (a group marked admin or auditor)':
      'Rolü değiştirir. Rolü dizin belirliyorsa (yönetici veya denetçi olarak işaretlenmiş bir grup) <0/>',
    'Check DNS': 'DNS’i denetle',
    'Check and save': 'Denetle ve kaydet',
    'Check the link, or go to your account.': 'Bağlantıyı denetleyin ya da hesabınıza gidin.',
    'Check your email': 'E-postanızı kontrol edin',
    'Check your spam folder, and that the address is right. Codes can take a minute.':
      'İstenmeyen e-posta klasörünüze ve adresin doğru olduğuna bakın. Kodların gelmesi bir dakika sürebilir.',
    'Checks tokens for': 'Şunlar için token denetler',
    'Choose a resource.': 'Bir kaynak seçin.',
    'Choose a session length from the list.': 'Listeden bir oturum süresi seçin.',
    'Choose admin or support': 'Yönetici ya da destek seçin',
    'Choose admin or support.': 'Yönetici ya da destek seçin.',
    'Choose now': 'Şimdi seçin',
    'Choose whether it manages your account, the next time you sign in.':
      'Hesabınızı onun yönetip yönetmeyeceğini bir sonraki girişinizde seçin.',
    'Choose which apps the accounts you manage may connect, owners’ too. Apps that aren’t allowed lose access within 15 minutes.':
      'Yönettiğiniz hesapların (sahiplerinkiler dahil) hangi uygulamaları bağlayabileceğini seçin. İzin verilmeyen uygulamalar 15 dakika içinde erişimini kaybeder.',
    'Chrome on Android': 'Android üzerinde Chrome',
    'Chrome on ChromeOS': 'ChromeOS üzerinde Chrome',
    'Chrome on Linux': 'Linux üzerinde Chrome',
    'Chrome on Windows': 'Windows üzerinde Chrome',
    'Chrome on iPad': 'iPad üzerinde Chrome',
    'Chrome on iPhone': 'iPhone üzerinde Chrome',
    'Chrome on macOS': 'macOS üzerinde Chrome',
    'Client ID': 'İstemci kimliği',
    'Client ID (the app’s metadata URL, or a registered client ID)':
      'İstemci kimliği (uygulamanın meta veri adresi ya da kayıtlı bir istemci kimliği)',
    'Client ID <0/>': 'İstemci kimliği <0/>',
    'Client authentication': 'İstemci kimlik doğrulaması',
    'Client secret': 'İstemci sırrı',
    'Client secret (basic)': 'İstemci sırrı (basic)',
    'Client secret expires (optional)': 'İstemci sırrının bitiş tarihi (isteğe bağlı)',
    'Close sign-up (invitation only)': 'Kaydı kapat (yalnızca davetle)',
    Code: 'Kod',
    'Code from the app': 'Uygulamadaki kod',
    'Code from your authenticator app': 'Doğrulama uygulamanızdaki kod',
    'Codes work once, for 10 minutes, in the browser that asked for them, and stop after 5 wrong tries. Ask for a new one.':
      'Kodlar, onları isteyen tarayıcıda bir kez ve 10 dakika boyunca çalışır; 5 yanlış denemeden sonra geçersiz olur. Yeni bir kod isteyin.',
    'Confirm deleting your account': 'Hesabınızı silmeyi onaylayın',
    'Confirm deletion': 'Silmeyi onaylayın',
    'Confirm deletion in the same browser': 'Silmeyi aynı tarayıcıda onaylayın',
    'Confirm it’s you': 'Kimliğinizi doğrulayın',
    'Confirm it’s you again, then add the passkey':
      'Kimliğinizi yeniden doğrulayın, ardından geçiş anahtarını ekleyin',
    'Confirm it’s you again, then add the passkey.':
      'Kimliğinizi yeniden doğrulayın, ardından geçiş anahtarını ekleyin.',
    'Confirm with Google': 'Google ile doğrulayın',
    'Confirm with an email code': 'E-posta koduyla doğrulayın',
    'Confirm your address': 'Adresinizi doğrulayın',
    'Confirm your email address': 'E-posta adresinizi doğrulayın',
    'Connect single sign-on': 'Çoklu oturum açmayı bağla',
    'Connect your directory': 'Dizininizi bağlayın',
    'Connected apps': 'Bağlı uygulamalar',
    'Connected apps: none right now': 'Bağlı uygulamalar: şu an yok',
    'Connection stopped': 'Bağlantı durduruldu',
    Consent: 'Onay',
    Continue: 'Devam et',
    'Continue in this browser.': 'Bu tarayıcıda devam edin.',
    'Continue to 2earl': '2earl’e devam et',
    'Continue with Google': 'Google ile devam et',
    'Continue with email': 'E-postayla devam et',
    'Continue with single sign-on': 'Çoklu oturum açmayla devam et',
    'Couldn’t read the provider’s configuration at {0}, or it names another issuer. Check the issuer URL.':
      'Sağlayıcının {0} adresindeki yapılandırması okunamadı ya da başka bir yayıncıyı belirtiyor. Yayıncı (issuer) URL’sini denetleyin.',
    'Counted from sign-in. Sessions end after 12 hours unused in any case.':
      'Girişten itibaren sayılır. Oturumlar her durumda 12 saat kullanılmayınca sona erer.',
    'Create a new client secret at your identity provider and save it, with its expiry date, on Domains & SSO before the old one stops working.':
      'Eskisi çalışmayı bırakmadan önce kimlik sağlayıcınızda yeni bir istemci sırrı oluşturun ve bitiş tarihiyle birlikte Alan adları ve SSO sayfasına kaydedin.',
    'Create a token': 'Token oluştur',
    'Create an organization': 'Kurum oluştur',
    'Create credentials': 'Kimlik bilgileri oluştur',
    'Create key': 'Anahtar oluştur',
    'Create new codes': 'Yeni kodlar oluştur',
    'Create one': 'Bir tane oluşturun',
    'Create one yourself': 'Kendiniz oluşturun',
    'Create organization': 'Kurumu oluştur',
    'Create the stream': 'Akışı oluştur',
    'Create, change and delete your prompts in Prompt Share':
      'Prompt Share’de prompt’larınızı oluşturma, değiştirme ve silme',
    'Created new recovery codes': 'Yeni kurtarma kodları oluşturdu',
    'Created when you add your first passkey or app.':
      'İlk geçiş anahtarınızı veya uygulamanızı eklediğinizde oluşturulur.',
    'Created {0}': '{0} tarihinde oluşturuldu',
    'Created {0}.': '{0} tarihinde oluşturuldu.',
    'Credentials for a service that checks tokens at <0/> (RFC 7662) instead of a Service Binding. Each sees only tokens issued for its own resource.':
      'Token’ları bir Service Binding yerine <0/> adresinde (RFC 7662) denetleyen bir hizmet için kimlik bilgileri. Her biri yalnızca kendi kaynağı için verilen token’ları görür.',
    'Data downloaded': 'Veriler indirildi',
    'Database backups, for up to 30 days, used only to recover from failures':
      'Yalnızca arızalardan kurtulmak için kullanılan, 30 güne kadar saklanan veritabanı yedekleri',
    Deactivate: 'Devre dışı bırak',
    'Deactivated by its organization': 'Kurumu tarafından devre dışı bırakıldı',
    Decline: 'Reddet',
    Delete: 'Sil',
    'Delete account': 'Hesabı sil',
    'Delete account…': 'Hesabı sil…',
    'Delete my account': 'Hesabımı sil',
    'Delete organization': 'Kurumu sil',
    'Delete organization…': 'Kurumu sil…',
    'Delete your 2earl account': '2earl hesabınızı silin',
    'Delete your account': 'Hesabınızı silin',
    'Delete {0} and disconnect their apps. This can’t be undone.':
      '{0} hesabını sil ve uygulamalarının bağlantısını kes. Bu geri alınamaz.',
    'Delete {0}, its memberships and invitations. Members keep their accounts. This can’t be undone.':
      '{0} kurumunu, üyeliklerini ve davetlerini sil. Üyeler hesaplarını korur. Bu geri alınamaz.',
    'Delete {0}’s account': '{0} hesabını sil',
    'Delete “{0}”': '“{0}” kurumunu sil',
    'Deleted accounts whose data a service hasn’t confirmed deleting yet. Delivery retries every 15 minutes':
      'Verilerinin silindiğini bir hizmetin henüz onaylamadığı silinmiş hesaplar. Gönderim her 15 dakikada bir yeniden denenir',
    'Deleted accounts whose data a service hasn’t confirmed deleting yet. Delivery retries every 15 minutes.':
      'Verilerinin silindiğini bir hizmetin henüz onaylamadığı silinmiş hesaplar. Gönderim her 15 dakikada bir yeniden denenir.',
    'Deleted now': 'Şimdi silinir',
    'Deletes the organization, its memberships and invitations, for everyone. Members keep their own accounts.':
      'Kurumu, üyeliklerini ve davetlerini herkes için siler. Üyeler kendi hesaplarını korur.',
    'Delete…': 'Sil…',
    'Deletion delivered to a service': 'Silme bir hizmete iletildi',
    'Deletion didn’t finish': 'Silme tamamlanmadı',
    'Deletion notices waiting': 'Bekleyen silme bildirimleri',
    'Deletion stopped': 'Silme durduruldu',
    Deny: 'Reddet',
    'Desktop client': 'Masaüstü istemcisi',
    Detail: 'Ayrıntı',
    Developers: 'Geliştiriciler',
    Devices: 'Cihazlar',
    'Didn’t get it?': 'Gelmedi mi?',
    'Directory added a member': 'Dizin bir üye ekledi',
    'Directory changed a group': 'Dizin bir grubu değiştirdi',
    'Directory changed a role': 'Dizin bir rolü değiştirdi',
    'Directory created a group': 'Dizin bir grup oluşturdu',
    'Directory created a managed account': 'Dizin yönetilen bir hesap oluşturdu',
    'Directory deactivated an account': 'Dizin bir hesabı devre dışı bıraktı',
    'Directory deleted a group': 'Dizin bir grubu sildi',
    'Directory provisioned a user': 'Dizin bir kullanıcı ekledi',
    'Directory reactivated an account': 'Dizin bir hesabı yeniden etkinleştirdi',
    'Directory removed a member': 'Dizin bir üyeyi çıkardı',
    'Directory removed a user': 'Dizin bir kullanıcıyı kaldırdı',
    'Directory scheduled an account deletion': 'Dizin bir hesap silme planladı',
    'Directory sync': 'Dizin eşitlemesi',
    'Directory sync (SCIM 2.0)': 'Dizin eşitlemesi (SCIM 2.0)',
    'Directory sync token created': 'Dizin eşitleme token’ı oluşturuldu',
    'Directory sync token revoked': 'Dizin eşitleme token’ı iptal edildi',
    'Directory updated a user': 'Dizin bir kullanıcıyı güncelledi',
    Disconnect: 'Bağlantıyı kes',
    'Disconnect {0}': '{0} bağlantısını kes',
    'Disconnected an app': 'Bir uygulamanın bağlantısını kesti',
    'Disconnected {0}': '{0} bağlantısını kesti',
    'Discovery:': 'Keşif:',
    Does: 'Yapar',
    Domain: 'Alan adı',
    'Domain added. Publish the TXT record, then check it':
      'Alan adı eklendi. TXT kaydını yayımlayın, ardından denetleyin',
    'Domain added. Publish the TXT record, then check it.':
      'Alan adı eklendi. TXT kaydını yayımlayın, ardından denetleyin.',
    'Domain removed': 'Alan adı kaldırıldı',
    'Domain removed.': 'Alan adı kaldırıldı.',
    'Domain verified': 'Alan adı doğrulandı',
    'Domain verified.': 'Alan adı doğrulandı.',
    Domains: 'Alan adları',
    'Domains & SSO': 'Alan adları ve SSO',
    'Domains &amp; SSO': 'Alan adları ve SSO',
    'Domains and directory sync': 'Alan adları ve dizin eşitlemesi',
    Done: 'Tamam',
    'Don’t ask again for this app for 30 days': 'Bu uygulama için 30 gün boyunca yeniden sorma',
    'Download a copy': 'Bir kopyasını indirin',
    'Download the log': 'Kaydı indirin',
    'Download your data': 'Verilerinizi indirin',
    'Downloaded your data': 'Verilerinizi indirdi',
    'Edge on Android': 'Android üzerinde Edge',
    'Edge on ChromeOS': 'ChromeOS üzerinde Edge',
    'Edge on Linux': 'Linux üzerinde Edge',
    'Edge on Windows': 'Windows üzerinde Edge',
    'Edge on iPad': 'iPad üzerinde Edge',
    'Edge on iPhone': 'iPhone üzerinde Edge',
    'Edge on macOS': 'macOS üzerinde Edge',
    'Email address': 'E-posta adresi',
    'Email address of an existing account': 'Mevcut bir hesabın e-posta adresi',
    'Email code': 'E-posta kodu',
    'Email code not sent (limit)': 'E-posta kodu gönderilmedi (sınır)',
    'Email code sent': 'E-posta kodu gönderildi',
    'Endpoint URL': 'Uç nokta URL’si',
    'Enter 1 to 10 redirect URIs, one per line: https, or http on localhost, 127.0.0.1 or [::1], without a fragment.':
      'Her satıra bir tane olmak üzere 1 ile 10 arasında yönlendirme URI’si girin: https ya da localhost, 127.0.0.1 veya [::1] üzerinde http, parça (#) olmadan.',
    'Enter a client ID': 'Bir istemci kimliği girin',
    'Enter a client ID.': 'Bir istemci kimliği girin.',
    'Enter a domain name, such as example.com': 'example.com gibi bir alan adı girin',
    'Enter a domain name, such as example.com.': 'example.com gibi bir alan adı girin.',
    'Enter a name for the resource server': 'Kaynak sunucusu için bir ad girin',
    'Enter a name for the resource server.': 'Kaynak sunucusu için bir ad girin.',
    'Enter a valid email address.': 'Geçerli bir e-posta adresi girin.',
    'Enter an email address like name@example.com.': 'ad@ornek.com gibi bir e-posta adresi girin.',
    'Enter an https URL.': 'Bir https URL’si girin.',
    'Enter one email address': 'Tek bir e-posta adresi girin',
    'Enter one email address.': 'Tek bir e-posta adresi girin.',
    'Enter the app’s client ID': 'Uygulamanın istemci kimliğini girin',
    'Enter the app’s client ID.': 'Uygulamanın istemci kimliğini girin.',
    'Enter the app’s name': 'Uygulamanın adını girin',
    'Enter the app’s name.': 'Uygulamanın adını girin.',
    'Enter the code your device shows, for example the 2earl command-line tool in your terminal.':
      'Cihazınızın gösterdiği kodu girin; örneğin terminalinizdeki 2earl komut satırı aracının gösterdiği kod.',
    'Enter the date the client secret expires, or leave it empty.':
      'İstemci sırrının bitiş tarihini girin ya da boş bırakın.',
    'Enter the identity provider’s metadata URL, or its entity ID, an https sign-in URL and its signing certificate.':
      'Kimlik sağlayıcının meta veri URL’sini ya da varlık kimliğini, bir https giriş URL’sini ve imzalama sertifikasını girin.',
    'Enter the provider’s https issuer URL, the client ID and the client secret.':
      'Sağlayıcının https yayıncı (issuer) URL’sini, istemci kimliğini ve istemci sırrını girin.',
    'Enter this code to add this address to your 2earl account. It works once, for 10 minutes.':
      'Bu adresi 2earl hesabınıza eklemek için bu kodu girin. Bir kez ve 10 dakika boyunca çalışır.',
    'Enter this code to add this address to your 2earl account:':
      'Bu adresi 2earl hesabınıza eklemek için bu kodu girin:',
    'Enter this code to confirm deleting your 2earl account. It works once, for 10 minutes.':
      '2earl hesabınızı silmeyi onaylamak için bu kodu girin. Bir kez ve 10 dakika boyunca çalışır.',
    'Enter this code to confirm deleting your 2earl account:':
      '2earl hesabınızı silmeyi onaylamak için bu kodu girin:',
    'Enter this code to sign in to 2earl, or to create your account. It works once, for 10 minutes.':
      '2earl’e giriş yapmak ya da hesabınızı oluşturmak için bu kodu girin. Bir kez ve 10 dakika boyunca çalışır.',
    'Enter this code to sign in to 2earl, or to create your account:':
      '2earl’e giriş yapmak ya da hesabınızı oluşturmak için bu kodu girin:',
    'Enter your work email address': 'İş e-posta adresinizi girin',
    'Enter your work email address.': 'İş e-posta adresinizi girin.',
    'Entity ID': 'Varlık kimliği (Entity ID)',
    'Entra ID: https://login.microsoftonline.com/&lt;tenant ID&gt;/v2.0 · Google Workspace: https://accounts.google.com · Okta: https://&lt;your domain&gt;.okta.com':
      'Entra ID: https://login.microsoftonline.com/&lt;kiracı kimliği&gt;/v2.0 · Google Workspace: https://accounts.google.com · Okta: https://&lt;alan adınız&gt;.okta.com',
    'Entra ID: the application’s “Sign on URL”. Okta: “Initiate login URI”, or a bookmark app. It starts sign-in through your provider, so the 2earl tile in My Apps or the Okta dashboard works.':
      'Entra ID: uygulamanın “Sign on URL” alanı. Okta: “Initiate login URI” ya da bir yer imi uygulaması. Girişi sağlayıcınız üzerinden başlatır; böylece My Apps’teki veya Okta panosundaki 2earl kutucuğu çalışır.',
    'Entra ID: “App Federation Metadata Url”. Okta: “Metadata URL” on the Sign On tab. 2earl reads the fields below from it, and again every day, so new signing certificates arrive by themselves. Leave it empty to enter them by hand.':
      'Entra ID: “App Federation Metadata Url”. Okta: Sign On sekmesindeki “Metadata URL”. 2earl aşağıdaki alanları buradan ve her gün yeniden okur; böylece yeni imzalama sertifikaları kendiliğinden gelir. Alanları elle girmek için boş bırakın.',
    'Entra ID: “App Federation Metadata Url”. Okta: “Metadata URL” on the Sign On tab. 2earl reads the fields below from it, and again every day, so new signing certificates arrive by themselves. Leave it empty to enter them by hand. <0>{0}</0>':
      'Entra ID: “App Federation Metadata Url”. Okta: Sign On sekmesindeki “Metadata URL”. 2earl aşağıdaki alanları buradan ve her gün yeniden okur; böylece yeni imzalama sertifikaları kendiliğinden gelir. Alanları elle girmek için boş bırakın. <0>{0}</0>',
    'Entra ID’s secrets expire. Owners get an email 30, 7 and 1 days before.':
      'Entra ID sırlarının süresi dolar. Sahipler 30, 7 ve 1 gün önce e-posta alır.',
    'Error on our side': 'Bizim tarafımızda bir hata oluştu',
    Event: 'Olay',
    'Every browser where your 2earl account is signed in. If you don’t recognise one, sign it out, then check how you sign in and add a second factor.':
      '2earl hesabınızın açık olduğu her tarayıcı. Tanımadığınız biri varsa oturumunu kapatın, ardından nasıl giriş yaptığınızı denetleyin ve ikinci bir doğrulama adımı ekleyin.',
    "Every change is in the organization's activity, with <0/> and the key's ID.":
      'Her değişiklik, <0/> ve anahtarın kimliğiyle birlikte kurumun etkinlik kaydındadır.',
    'Every event, not only the latest 200, with times, people, apps and network prefixes. The log keeps 90 days; download it or stream it to keep it longer.':
      'Yalnızca son 200 olay değil, her olay; zamanları, kişileri, uygulamaları ve ağ önekleriyle. Kayıt 90 gün tutulur; daha uzun saklamak için indirin ya da akışla aktarın.',
    'Every other device is signed out': 'Diğer tüm cihazların oturumu kapatıldı',
    'Every other device is signed out.': 'Diğer tüm cihazların oturumu kapatıldı.',
    'Every owner gets these emails, including the one who made the change.':
      'Değişikliği yapan da dahil her sahip bu e-postaları alır.',
    'Every signed-in browser, including this one': 'Bu dahil, oturum açık her tarayıcı',
    Everyone: 'Herkes',
    'Everything your account holds is yours to take with you or to delete.':
      'Hesabınızdaki her şey sizindir: yanınızda götürebilir ya da silebilirsiniz.',
    Expired: 'Süresi doldu',
    'Expires {0}': 'Bitiş {0}',
    'Failing: the last delivery was refused ({0}). Retrying, nothing is skipped':
      'Başarısız: son gönderim reddedildi ({0}). Yeniden deneniyor, hiçbir şey atlanmıyor',
    'Failing: the last delivery was refused ({0}). Retrying, nothing is skipped.':
      'Başarısız: son gönderim reddedildi ({0}). Yeniden deneniyor, hiçbir şey atlanmıyor.',
    Filter: 'Filtrele',
    Find: 'Bul',
    'Find by email address or name': 'E-posta adresi veya ada göre bulun',
    'Firefox on Android': 'Android üzerinde Firefox',
    'Firefox on ChromeOS': 'ChromeOS üzerinde Firefox',
    'Firefox on Linux': 'Linux üzerinde Firefox',
    'Firefox on Windows': 'Windows üzerinde Firefox',
    'Firefox on iPad': 'iPad üzerinde Firefox',
    'Firefox on iPhone': 'iPhone üzerinde Firefox',
    'Firefox on macOS': 'macOS üzerinde Firefox',
    First: 'İlk',
    For: 'Kimin için',
    "For an organization's own scripts: HR syncs, offboarding tools, log collectors. Owners create keys on the organization's <0>Settings</0> page. A key is shown once; 2earl keeps only its SHA-256.":
      'Bir kurumun kendi betikleri için: İK eşitlemeleri, işten ayrılma araçları, kayıt toplayıcılar. Sahipler anahtarları kurumun <0>Ayarlar</0> sayfasında oluşturur. Bir anahtar bir kez gösterilir; 2earl yalnızca SHA-256 özetini saklar.',
    'For apps that can’t publish a client metadata document. Public clients only: they use PKCE and have no secret.':
      'İstemci meta veri belgesi yayımlayamayan uygulamalar için. Yalnızca açık istemciler: PKCE kullanırlar ve sırları yoktur.',
    'For the accounts you manage. Owners keep every way in and every network, so a broken identity provider or a new office network can’t lock you out; the second-factor rules and the session length apply to them too.':
      'Yönettiğiniz hesaplar için. Sahipler her giriş yolunu ve her ağı korur; böylece bozuk bir kimlik sağlayıcı ya da yeni bir ofis ağı sizi dışarıda bırakamaz. İkinci doğrulama adımı kuralları ve oturum süresi onlar için de geçerlidir.',
    'For your own scripts: read members, domains and the audit log, and with a read-and-write key change roles, deactivate and reactivate managed accounts, and remove members. The API never acts on owners. Base URL <0/>; see <1>the API reference</1>.':
      'Kendi betikleriniz için: üyeleri, alan adlarını ve denetim kaydını okuyun; okuma ve yazma anahtarıyla rolleri değiştirin, yönetilen hesapları devre dışı bırakıp yeniden etkinleştirin ve üyeleri çıkarın. API sahipler üzerinde asla işlem yapmaz. Temel URL <0/>; <1>API başvurusuna</1> bakın.',
    'For your safety, the link works only in the browser where you asked for the code. Go back to that browser and open the link there, or type the 6-digit code from the email.':
      'Güvenliğiniz için bağlantı yalnızca kodu istediğiniz tarayıcıda çalışır. O tarayıcıya dönüp bağlantıyı orada açın ya da e-postadaki 6 haneli kodu yazın.',
    'From your directory': 'Dizininizden',
    'Get a new code': 'Yeni kod al',
    'Give the key a name': 'Anahtara bir ad verin',
    'Give the key a name.': 'Anahtara bir ad verin.',
    'Go back to your device: it continues on its own in a few seconds. You can close this page.':
      'Cihazınıza dönün: birkaç saniye içinde kendiliğinden devam eder. Bu sayfayı kapatabilirsiniz.',
    'Go to 2earl.com': '2earl.com’a git',
    'Go to your account': 'Hesabınıza gidin',
    Google: 'Google',
    'Google and email code': 'Google ve e-posta kodu',
    'Google didn’t confirm it was you: the request expired, was cancelled, or you signed out in between. Nothing was deleted.':
      'Google kimliğinizi doğrulamadı: istek süresi doldu, iptal edildi ya da arada çıkış yaptınız. Hiçbir şey silinmedi.',
    'Google still lists 2earl among the apps you signed in to. You can remove it in your Google Account under Security → Your connections to third-party apps &amp; services.':
      'Google, 2earl’ü hâlâ giriş yaptığınız uygulamalar arasında gösteriyor. Google Hesabınızda Güvenlik → Üçüncü taraf uygulamalar ve hizmetlerle bağlantılarınız bölümünden kaldırabilirsiniz.',
    'Google will ask you to choose your account. Choose the one you sign in to 2earl with.':
      'Google sizden hesabınızı seçmenizi isteyecek. 2earl’e giriş yaptığınız hesabı seçin.',
    'Groups and roles': 'Gruplar ve roller',
    'Groups your directory sends appear here. Give a group the admin or auditor role, and your directory decides who has it.':
      'Dizininizin gönderdiği gruplar burada görünür. Bir gruba yönetici ya da denetçi rolünü verin; kimin bu role sahip olacağına dizininiz karar verir.',
    'How you sign in': 'Nasıl giriş yaptığınız',
    'I understand my account and connected apps can’t be restored.':
      'Hesabımın ve bağlı uygulamalarımın geri getirilemeyeceğini anlıyorum.',
    'I want to delete this account and its data for good.':
      'Bu hesabı ve verilerini kalıcı olarak silmek istiyorum.',
    'I want to leave this organization. Rejoining needs a new invitation.':
      'Bu kurumdan ayrılmak istiyorum. Yeniden katılmak için yeni bir davet gerekir.',
    'ID <0/>': 'Kimlik <0/>',
    'ID <0/> · for <1/>': 'Kimlik <0/> · kaynak <1/>',
    'ISO 8601 time: events at or after it': 'ISO 8601 zamanı: o andaki ve sonraki olaylar',
    'Identity provider entity ID (issuer)': 'Kimlik sağlayıcının varlık kimliği (issuer)',
    'If this wasn’t you, disconnect the app and review the devices signed in to your account.':
      'Bunu siz yapmadıysanız uygulamanın bağlantısını kesin ve hesabınızda oturumu açık cihazları gözden geçirin.',
    'If this wasn’t you, review how you sign in and the devices signed in to your account, and add a second factor.':
      'Bunu siz yapmadıysanız nasıl giriş yaptığınızı ve hesabınızda oturumu açık cihazları gözden geçirin ve ikinci bir doğrulama adımı ekleyin.',
    'If you can’t use your passkey or app, each of these codes lets you in once. This is the only time they’re shown.':
      'Geçiş anahtarınızı veya uygulamanızı kullanamazsanız bu kodların her biri sizi bir kez içeri alır. Kodlar yalnızca bu kez gösterilir.',
    'If you didn’t ask for it, you can ignore this email. Nobody can use it without access to your inbox.':
      'Bunu siz istemediyseniz bu e-postayı yok sayabilirsiniz. Gelen kutunuza erişimi olmayan kimse onu kullanamaz.',
    'If you didn’t ask to delete your account, sign in and add a second factor: someone may be using your account.':
      'Hesabınızı silmeyi siz istemediyseniz giriş yapın ve ikinci bir doğrulama adımı ekleyin: biri hesabınızı kullanıyor olabilir.',
    'If you or another owner expected this, there’s nothing to do. If not, check the organization’s activity, undo the change, and sign out the account that made it; an owner’s account can be secured from its own Security page.':
      'Bunu siz ya da başka bir sahip bekliyorduysanız yapılacak bir şey yok. Beklemiyorduysanız kurumun etkinliğine bakın, değişikliği geri alın ve değişikliği yapan hesabın oturumlarını kapatın; bir sahibin hesabı kendi Güvenlik sayfasından güvenceye alınabilir.',
    'If your organization connected its sign-in to 2earl, enter your work address and we’ll send you there.':
      'Kurumunuz giriş hizmetini 2earl’e bağladıysa iş adresinizi girin, sizi oraya yönlendirelim.',
    Imprint: 'Künye',
    'In use by your people': 'Kişileriniz tarafından kullanılıyor',
    Invitation: 'Davet',
    'Invitation added': 'Davet eklendi',
    'Invitation added.': 'Davet eklendi.',
    'Invitation declined': 'Davet reddedildi',
    'Invitation declined.': 'Davet reddedildi.',
    'Invitation removed': 'Davet kaldırıldı',
    'Invitation sent': 'Davet gönderildi',
    'Invitation sent again. It works for another 14 days':
      'Davet yeniden gönderildi. 14 gün daha geçerli',
    'Invitation sent again. It works for another 14 days.':
      'Davet yeniden gönderildi. 14 gün daha geçerli.',
    'Invitation sent.': 'Davet gönderildi.',
    'Invitation sent. It works for 14 days': 'Davet gönderildi. 14 gün boyunca geçerli',
    'Invitation sent. It works for 14 days.': 'Davet gönderildi. 14 gün boyunca geçerli.',
    'Invitation used': 'Davet kullanıldı',
    'Invitation withdrawn': 'Davet geri alındı',
    'Invitation withdrawn.': 'Davet geri alındı.',
    Invitations: 'Davetler',
    Invite: 'Davet et',
    'Invite an organization': 'Bir kurumu davet edin',
    'Invite by email address': 'E-posta adresiyle davet edin',
    'Invite people': 'Kişileri davet edin',
    Invited: 'Davet edildi',
    'Invited someone to set up an organization': 'Birini kurum kurmaya davet etti',
    'Invited to an organization': 'Bir kuruma davet edildi',
    'Invited {0}': '{0} tarihinde davet edildi',
    'Issuer URL': 'Yayıncı (issuer) URL’si',
    'It also asked for permissions 2earl doesn’t grant: <0/>. They will not be given.':
      '2earl’ün vermediği izinleri de istedi: <0/>. Bunlar verilmeyecek.',
    'It can deactivate or delete this account.': 'Bu hesabı devre dışı bırakabilir veya silebilir.',
    'It can require you to sign in through its single sign-on.':
      'Çoklu oturum açma hizmeti üzerinden giriş yapmanızı zorunlu tutabilir.',
    'It is asking only to know that you have a 2earl account':
      'Yalnızca bir 2earl hesabınız olduğunu bilmek istiyor',
    'It is asking only to know that you have a 2earl account.':
      'Yalnızca bir 2earl hesabınız olduğunu bilmek istiyor.',
    'It was already used, withdrawn or declined, or it expired after 7 days. Ask the person who invited you to send a new one.':
      'Zaten kullanılmış, geri alınmış veya reddedilmiş ya da 7 gün sonra süresi dolmuş. Sizi davet eden kişiden yeni bir davet göndermesini isteyin.',
    'It was used, withdrawn or has expired. If you still need an organization, ask 2earl to invite you again.':
      'Kullanılmış, geri alınmış ya da süresi dolmuş. Hâlâ bir kuruma ihtiyacınız varsa 2earl’den sizi yeniden davet etmesini isteyin.',
    'It will be able to': 'Şunları yapabilecek',
    'I’ve saved them': 'Kaydettim',
    'Join organization': 'Kuruma katıl',
    'Join {0}': '{0} kurumuna katılın',
    'Join “{0}”': '“{0}” kurumuna katılın',
    'Join “{0}” on 2earl': '2earl’de “{0}” kurumuna katılın',
    'Joined an organization': 'Bir kuruma katıldı',
    'Joined {0}': '{0} tarihinde katıldı',
    'Joiners get an account, leavers lose access at once (SCIM 2.0).':
      'Katılanlar bir hesap alır, ayrılanlar erişimini hemen kaybeder (SCIM 2.0).',
    'Keep account': 'Hesabı tut',
    'Keep it': 'Tut',
    'Keep it your own': 'Kendinize ait tutun',
    'Keep them in a password manager, or <0>download them as a text file</0>.':
      'Onları bir parola yöneticisinde saklayın ya da <0>metin dosyası olarak indirin</0>.',
    'Kept for a limited time': 'Sınırlı bir süre saklananlar',
    Key: 'Anahtar',
    'Key revoked. It stops working at once.': 'Anahtar iptal edildi. Hemen çalışmayı bırakır.',
    Language: 'Dil',
    'Last 30 days': 'Son 30 gün',
    'Last 7 days': 'Son 7 gün',
    'Last 90 days': 'Son 90 gün',
    'Last read recently': 'Kısa süre önce okundu',
    'Last read recently: {0}': 'Kısa süre önce okundu: {0}',
    'Last used {0}': 'Son kullanım {0}',
    Leave: 'Ayrıl',
    'Leave organization': 'Kurumdan ayrıl',
    'Left an organization': 'Bir kurumdan ayrıldı',
    'Let it manage my account': 'Hesabımı yönetmesine izin ver',
    'Let people sign in this way': 'Kişilerin bu şekilde giriş yapmasına izin ver',
    'Let people sign in this way (turns OpenID Connect off)':
      'Kişilerin bu şekilde giriş yapmasına izin ver (OpenID Connect’i kapatır)',
    'Let people sign in this way (turns SAML off)':
      'Kişilerin bu şekilde giriş yapmasına izin ver (SAML’i kapatır)',
    'Let the organization manage it': 'Kurumun yönetmesine izin verin',
    "Lifts the organization's deactivation": 'Kurumun devre dışı bırakmasını kaldırır',
    'Make admin': 'Yönetici yap',
    'Make auditor': 'Denetçi yap',
    'Make member': 'Üye yap',
    'Make owner': 'Sahip yap',
    'Make support': 'Destek yap',
    Manage: 'Yönet',
    'Manage accounts': 'Hesapları yönet',
    'Manage the 2earl accounts at a verified domain. New accounts there are managed from the start; people who already have one choose at their next sign-in, or keep it their own by removing the address. You can deactivate and delete managed accounts, and require your single sign-on. People can always download their data.':
      'Doğrulanmış bir alan adındaki 2earl hesaplarını yönetin. Oradaki yeni hesaplar baştan yönetilir; zaten hesabı olanlar bir sonraki girişlerinde seçim yapar ya da adresi kaldırarak hesabı kendilerine ait tutar. Yönetilen hesapları devre dışı bırakabilir, silebilir ve çoklu oturum açma hizmetinizi zorunlu tutabilirsiniz. Kişiler verilerini her zaman indirebilir.',
    'Manage the accounts at it': 'Oradaki hesapları yönetin',
    'Manage your own account on the account page.': 'Kendi hesabınızı hesap sayfasında yönetin.',
    Managed: 'Yönetilen',
    'Managed accounts': 'Yönetilen hesaplar',
    'Managed accounts can sign in any way again':
      'Yönetilen hesaplar yeniden her yolla giriş yapabilir',
    'Managed accounts can sign in any way again.':
      'Yönetilen hesaplar yeniden her yolla giriş yapabilir.',
    'Managed accounts may connect any app again':
      'Yönetilen hesaplar yeniden herhangi bir uygulamayı bağlayabilir',
    'Managed accounts may connect any app again.':
      'Yönetilen hesaplar yeniden herhangi bir uygulamayı bağlayabilir.',
    'Managed accounts may now use only the allowed apps':
      'Yönetilen hesaplar artık yalnızca izin verilen uygulamaları kullanabilir',
    'Managed accounts may now use only the allowed apps.':
      'Yönetilen hesaplar artık yalnızca izin verilen uygulamaları kullanabilir.',
    'Managed accounts now sign in only with single sign-on':
      'Yönetilen hesaplar artık yalnızca çoklu oturum açmayla giriş yapar',
    'Managed accounts now sign in only with single sign-on.':
      'Yönetilen hesaplar artık yalnızca çoklu oturum açmayla giriş yapar.',
    'Managed accounts released': 'Yönetilen hesaplar bırakıldı',
    'Managed accounts sign in only through your identity provider. Owners can still sign in other ways, so a broken identity provider can’t lock you out. Sessions started another way end at once.':
      'Yönetilen hesaplar yalnızca kimlik sağlayıcınız üzerinden giriş yapar. Sahipler başka yollarla da giriş yapabilir; böylece bozuk bir kimlik sağlayıcı sizi dışarıda bırakamaz. Başka bir yolla başlatılan oturumlar hemen sona erer.',
    'Managed by your organization': 'Kurumunuz tarafından yönetiliyor',
    'Managed by “{0}”: it can require its single sign-on, and deactivate or delete this account.':
      '“{0}” tarafından yönetiliyor: çoklu oturum açma hizmetini zorunlu tutabilir, bu hesabı devre dışı bırakabilir veya silebilir.',
    'Managed since {0}': '{0} tarihinden beri yönetiliyor',
    'Mark a group admin or auditor, and your directory decides who has that role. Owners never change':
      'Bir grubu yönetici ya da denetçi olarak işaretleyin; o role kimin sahip olacağına dizininiz karar verir. Sahipler asla değişmez',
    'Mark a group admin or auditor, and your directory decides who has that role. Owners never change.':
      'Bir grubu yönetici ya da denetçi olarak işaretleyin; o role kimin sahip olacağına dizininiz karar verir. Sahipler asla değişmez.',
    'Mark as verified': 'Doğrulanmış olarak işaretle',
    Meaning: 'Anlamı',
    Member: 'Üye',
    'Member removed': 'Üye çıkarıldı',
    'Member removed.': 'Üye çıkarıldı.',
    'Member since {0}': '{0} tarihinden beri üye',
    Members: 'Üyeler',
    'Members <0>{0}</0>': 'Üyeler <0>{0}</0>',
    'Members can see who else is in the organization. Everyone here sees each member’s name and email address.':
      'Üyeler kurumda başka kimlerin olduğunu görebilir. Buradaki herkes her üyenin adını ve e-posta adresini görür.',
    'Members of the organization will see your name and email address, and you’ll see theirs. Your account stays yours: you can leave at any time.':
      'Kurumun üyeleri adınızı ve e-posta adresinizi görecek, siz de onlarınkini göreceksiniz. Hesabınız size ait kalır: istediğiniz zaman ayrılabilirsiniz.',
    Metadata: 'Meta veri',
    'Metadata URL (recommended)': 'Meta veri URL’si (önerilir)',
    'Microsoft Entra ID, Okta and other directories provision people and groups into the organization. Owners create a token on <0>Domains &amp; SSO</0>, after verifying a domain.':
      'Microsoft Entra ID, Okta ve diğer dizinler kişileri ve grupları kuruma ekler. Sahipler bir alan adını doğruladıktan sonra <0>Alan adları ve SSO</0> sayfasında bir token oluşturur.',
    Name: 'Ad',
    'Name (optional)': 'Ad (isteğe bağlı)',
    'Name ID': 'Name ID',
    Network: 'Ağ',
    'Network prefixes are shortened IP addresses (/24 for IPv4, /48 for IPv6). Full IP addresses are never stored':
      'Ağ önekleri kısaltılmış IP adresleridir (IPv4 için /24, IPv6 için /48). Tam IP adresleri asla saklanmaz',
    'Network prefixes are shortened IP addresses (/24 for IPv4, /48 for IPv6). Full IP addresses are never stored.':
      'Ağ önekleri kısaltılmış IP adresleridir (IPv4 için /24, IPv6 için /48). Tam IP adresleri asla saklanmaz.',
    'New events are sent within a minute to an https endpoint of yours that accepts JSON (for example a small relay in front of Splunk, Datadog or Microsoft Sentinel), in batches of up to 500, each signed. Failed deliveries are retried until they’re accepted.':
      'Yeni olaylar bir dakika içinde, JSON kabul eden bir https uç noktanıza (örneğin Splunk, Datadog veya Microsoft Sentinel önündeki küçük bir aktarıcı) her biri imzalı, en fazla 500’lük gruplar halinde gönderilir. Başarısız gönderimler kabul edilene kadar yeniden denenir.',
    'New here? The same buttons create your account. With email, there’s no password: we send you a code each time.':
      'Yeni misiniz? Aynı düğmeler hesabınızı da oluşturur. E-postayla parola yoktur: her seferinde size bir kod göndeririz.',
    'New recovery codes for your 2earl account': '2earl hesabınız için yeni kurtarma kodları',
    'New recovery codes were created': 'Yeni kurtarma kodları oluşturuldu',
    'New recovery codes were created for your 2earl account. The earlier ones no longer work':
      '2earl hesabınız için yeni kurtarma kodları oluşturuldu. Öncekiler artık çalışmıyor',
    'New recovery codes were created for your 2earl account. The earlier ones no longer work.':
      '2earl hesabınız için yeni kurtarma kodları oluşturuldu. Öncekiler artık çalışmıyor.',
    'New role for {0}': '{0} için yeni rol',
    'New secret': 'Yeni sır',
    'Next signing certificate (optional)': 'Sonraki imzalama sertifikası (isteğe bağlı)',
    'Next signing certificate (optional) <0>Expires {0}</0>':
      'Sonraki imzalama sertifikası (isteğe bağlı) <0>Bitiş {0}</0>',
    'No 2earl account signs in with that address. Ask them to create one first (add a sign-up invitation if sign-up is closed).':
      'Bu adresle giriş yapan bir 2earl hesabı yok. Önce bir hesap oluşturmalarını isteyin (kayıt kapalıysa bir kayıt daveti ekleyin).',
    'No account matches': 'Eşleşen hesap yok',
    'No account matches.': 'Eşleşen hesap yok.',
    'No app with that client ID has registered with 2earl.':
      'Bu istemci kimliğiyle 2earl’e kayıtlı bir uygulama yok.',
    'No app with that client ID: it isn’t registered, and no valid metadata document could be fetched from it.':
      'Bu istemci kimliğine sahip bir uygulama yok: kayıtlı değil ve ondan geçerli bir meta veri belgesi alınamadı.',
    'No apps allowed yet.': 'Henüz izin verilen uygulama yok.',
    'No apps are connected. When you allow an app to act for you, it appears here and you can disconnect it at any time.':
      'Bağlı uygulama yok. Bir uygulamanın sizin adınıza işlem yapmasına izin verdiğinizde burada görünür ve bağlantısını istediğiniz zaman kesebilirsiniz.',
    'No code sent': 'Kod gönderilmedi',
    'No domains.': 'Alan adı yok.',
    'No invitations yet.': 'Henüz davet yok.',
    'No organization given': 'Kurum belirtilmedi',
    'No organization given.': 'Kurum belirtilmedi.',
    'No organization signs in this address with single sign-on. Sign in another way.':
      'Bu adresle çoklu oturum açma kullanan bir kurum yok. Başka bir yolla giriş yapın.',
    'No organizations yet.': 'Henüz kurum yok.',
    'No passkey on this account': 'Bu hesapta geçiş anahtarı yok',
    'No passkey on this account.': 'Bu hesapta geçiş anahtarı yok.',
    'No passkeys yet.': 'Henüz geçiş anahtarı yok.',
    'No registered apps.': 'Kayıtlı uygulama yok.',
    'No resource servers.': 'Kaynak sunucusu yok.',
    'No staff besides you.': 'Sizden başka ekip üyesi yok.',
    'No user given': 'Kullanıcı belirtilmedi',
    'No user given.': 'Kullanıcı belirtilmedi.',
    'No verified apps.': 'Doğrulanmış uygulama yok.',
    None: 'Yok',
    'Not a registered app': 'Kayıtlı bir uygulama değil',
    'Not a registered app.': 'Kayıtlı bir uygulama değil.',
    'Not deleted': 'Silinmez',
    'Not from this network': 'Bu ağdan olmaz',
    'Not managed: accounts there belong to their people':
      'Yönetilmiyor: oradaki hesaplar sahiplerine ait',
    'Not now': 'Şimdi değil',
    'Not set up': 'Kurulmadı',
    'Not signed in': 'Giriş yapılmadı',
    'Not verified': 'Doğrulanmadı',
    'Note (optional)': 'Not (isteğe bağlı)',
    'Nothing changed': 'Hiçbir şey değişmedi',
    'Nothing changed: an organization always keeps at least one owner':
      'Hiçbir şey değişmedi: bir kurumun her zaman en az bir sahibi olur',
    'Nothing changed: an organization always keeps at least one owner.':
      'Hiçbir şey değişmedi: bir kurumun her zaman en az bir sahibi olur.',
    'Nothing changes until you choose.': 'Siz seçene kadar hiçbir şey değişmez.',
    'Nothing was added': 'Hiçbir şey eklenmedi',
    'Nothing was approved': 'Hiçbir şey onaylanmadı',
    'Nothing yet.': 'Henüz bir şey yok.',
    'Nothing yet. Invitations, role changes, members joining and leaving, directory changes, and the sign-ins of accounts you manage appear here.':
      'Henüz bir şey yok. Davetler, rol değişiklikleri, katılan ve ayrılan üyeler, dizin değişiklikleri ve yönettiğiniz hesapların girişleri burada görünür.',
    'Nothing you did caused this. Try again in a moment; if it keeps happening, write to us with the reference below.':
      'Buna sizin yaptığınız bir şey neden olmadı. Biraz sonra yeniden deneyin; devam ederse aşağıdaki referansla bize yazın.',
    Off: 'Kapalı',
    'Off: managed accounts may connect any app.':
      'Kapalı: yönetilen hesaplar herhangi bir uygulamayı bağlayabilir.',
    'On, with OpenID Connect': 'Açık, OpenID Connect ile',
    'On, with SAML 2.0': 'Açık, SAML 2.0 ile',
    'One 2earl account for every 2earl service, and one place to decide which apps may act for you.':
      'Her 2earl hizmeti için tek bir 2earl hesabı ve sizin adınıza hangi uygulamaların işlem yapabileceğine karar verdiğiniz tek bir yer.',
    'One JSON file with your profile, sign-in methods, devices, connected apps, organizations and security events, and what 2earl services hold about you.':
      'Profiliniz, giriş yöntemleriniz, cihazlarınız, bağlı uygulamalarınız, kurumlarınız ve güvenlik olaylarınızla 2earl hizmetlerinin hakkınızda tuttuklarını içeren tek bir JSON dosyası.',
    'One account for every 2earl service.': 'Her 2earl hizmeti için tek hesap.',
    'One more step': 'Bir adım daha',
    'One range per line (IPv4 or IPv6, CIDR), up to 50. Empty: anywhere. Apps that people connected keep working elsewhere.':
      'Her satıra bir aralık (IPv4 veya IPv6, CIDR), en fazla 50. Boş: her yerden. Kişilerin bağladığı uygulamalar başka yerlerde çalışmaya devam eder.',
    'Only allow the apps below': 'Yalnızca aşağıdaki uygulamalara izin ver',
    'Only continue if you started this yourself, on a device in front of you. 2earl never asks you for this code by email, chat or phone.':
      'Yalnızca bunu kendiniz, önünüzdeki bir cihazda başlattıysanız devam edin. 2earl bu kodu sizden asla e-postayla, sohbetle ya da telefonla istemez.',
    'Only owners and admins can invite people.':
      'Yalnızca sahipler ve yöneticiler kişileri davet edebilir.',
    'Only owners and admins can withdraw invitations':
      'Davetleri yalnızca sahipler ve yöneticiler geri alabilir',
    'Only owners and admins can withdraw invitations.':
      'Davetleri yalnızca sahipler ve yöneticiler geri alabilir.',
    'Only owners can act on owners': 'Sahipler üzerinde yalnızca sahipler işlem yapabilir',
    'Only owners can act on owners.': 'Sahipler üzerinde yalnızca sahipler işlem yapabilir.',
    'Only owners can delete the organization.': 'Kurumu yalnızca sahipler silebilir.',
    'Only owners can make or change owners.':
      'Sahipleri yalnızca sahipler belirleyebilir veya değiştirebilir.',
    'Only owners can remove owners.': 'Sahipleri yalnızca sahipler çıkarabilir.',
    'Only owners can rename the organization.': 'Kurumun adını yalnızca sahipler değiştirebilir.',
    'Only the owner changes the owner’s account.': 'Sahibin hesabını yalnızca sahip değiştirir.',
    'Open Domains & SSO': 'Alan adları ve SSO’yu açın',
    'Open invitations': 'Açık davetler',
    'Open sign-up': 'Açık kayıt',
    'Open the activity': 'Etkinliği açın',
    'Open the admin pages': 'Yönetim sayfalarını açın',
    'Open the invitation': 'Daveti açın',
    'Open the invitation and sign in with this email address to accept or decline it.':
      'Daveti açın ve kabul etmek ya da reddetmek için bu e-posta adresiyle giriş yapın.',
    'Open the invitation, then sign in with this email address, or create your account with it. You choose the organization’s name.':
      'Daveti açın, ardından bu e-posta adresiyle giriş yapın ya da onunla hesabınızı oluşturun. Kurumun adını siz seçersiniz.',
    'Open the link where you asked for it': 'Bağlantıyı istediğiniz yerde açın',
    'Open your organizations': 'Kurumlarınızı açın',
    'OpenID Connect: Microsoft Entra ID, Google Workspace, Okta and others':
      'OpenID Connect: Microsoft Entra ID, Google Workspace, Okta ve diğerleri',
    'Opera on Android': 'Android üzerinde Opera',
    'Opera on ChromeOS': 'ChromeOS üzerinde Opera',
    'Opera on Linux': 'Linux üzerinde Opera',
    'Opera on Windows': 'Windows üzerinde Opera',
    'Opera on iPad': 'iPad üzerinde Opera',
    'Opera on iPhone': 'iPhone üzerinde Opera',
    'Opera on macOS': 'macOS üzerinde Opera',
    'Or paste this address into your browser:': 'Ya da bu adresi tarayıcınıza yapıştırın:',
    Organization: 'Kurum',
    'Organization allowed an app': 'Kurum bir uygulamaya izin verdi',
    'Organization changed its audit stream': 'Kurum denetim akışını değiştirdi',
    'Organization changed its security rules': 'Kurum güvenlik kurallarını değiştirdi',
    'Organization changed required SSO': 'Kurum zorunlu SSO ayarını değiştirdi',
    'Organization changed which apps its accounts may use':
      'Kurum hesaplarının kullanabileceği uygulamaları değiştirdi',
    'Organization created': 'Kurum oluşturuldu',
    'Organization created an API key': 'Kurum bir API anahtarı oluşturdu',
    'Organization created. Invite people below.':
      'Kurum oluşturuldu. Aşağıdan kişileri davet edin.',
    'Organization deactivated an account': 'Kurum bir hesabı devre dışı bıraktı',
    'Organization deleted': 'Kurum silindi',
    'Organization deleted an account': 'Kurum bir hesabı sildi',
    'Organization deleted by admin': 'Kurum yönetici tarafından silindi',
    'Organization deleted.': 'Kurum silindi.',
    'Organization deletion delivered to a service': 'Kurum silme bir hizmete iletildi',
    'Organization domain added': 'Kurum alan adı eklendi',
    'Organization domain removed': 'Kurum alan adı kaldırıldı',
    'Organization domain verified': 'Kurum alan adı doğrulandı',
    'Organization downloaded its audit log': 'Kurum denetim kaydını indirdi',
    'Organization gave a directory group a role': 'Kurum bir dizin grubuna rol verdi',
    'Organization invitation declined': 'Kurum daveti reddedildi',
    'Organization invitation withdrawn': 'Kurum daveti geri alındı',
    'Organization manages a domain': 'Kurum bir alan adını yönetiyor',
    'Organization name': 'Kurum adı',
    'Organization name (optional; they can change it)':
      'Kurum adı (isteğe bağlı; değiştirebilirler)',
    'Organization opened by staff': 'Kurum ekip tarafından açıldı',
    'Organization reactivated': 'Kurum yeniden etkinleştirildi',
    'Organization reactivated an account': 'Kurum bir hesabı yeniden etkinleştirdi',
    'Organization reactivated.': 'Kurum yeniden etkinleştirildi.',
    'Organization removed an allowed app': 'Kurum izin verilen bir uygulamayı kaldırdı',
    'Organization renamed.': 'Kurumun adı değiştirildi.',
    'Organization revoked an API key': 'Kurum bir API anahtarını iptal etti',
    'Organization role changed': 'Kurum rolü değişti',
    'Organization saved OpenID Connect sign-on': 'Kurum OpenID Connect girişini kaydetti',
    'Organization setup invitation sent again': 'Kurum kurulum daveti yeniden gönderildi',
    'Organization setup invitation withdrawn': 'Kurum kurulum daveti geri alındı',
    'Organization signed an account out everywhere':
      'Kurum bir hesabın her yerdeki oturumunu kapattı',
    'Organization stopped managing a domain': 'Kurum bir alan adını yönetmeyi bıraktı',
    'Organization suspended': 'Kurum askıya alındı',
    'Organization suspended.': 'Kurum askıya alındı.',
    Organizations: 'Kurumlar',
    'Organizations are set up by invitation': 'Kurumlar davetle kurulur',
    'Organizations are set up by invitation. The person you invite signs in with the address (or creates an account with it), names the organization and becomes its owner: its top admin, who adds the other admins and members.':
      'Kurumlar davetle kurulur. Davet ettiğiniz kişi o adresle giriş yapar (ya da onunla hesap oluşturur), kuruma bir ad verir ve sahibi olur: diğer yöneticileri ve üyeleri ekleyen en üst yönetici.',
    Other: 'Diğer',
    Overview: 'Genel bakış',
    Owner: 'Sahip',
    'Owners and admins of 2earl invite organizations. You can send an invitation that is still waiting again.':
      'Kurumları 2earl’ün sahibi ve yöneticileri davet eder. Hâlâ bekleyen bir daveti yeniden gönderebilirsiniz.',
    'Owners can do everything, including renaming and deleting the organization. Everyone here sees each member’s name and email address.':
      'Sahipler, kurumun adını değiştirmek ve kurumu silmek dahil her şeyi yapabilir. Buradaki herkes her üyenin adını ve e-posta adresini görür.',
    'Owners warned that SSO credentials expire':
      'Sahiplere SSO kimlik bilgilerinin süresinin dolacağı bildirildi',
    'Page not found': 'Sayfa bulunamadı',
    'Passkeys <0>Recommended</0>': 'Geçiş anahtarları <0>Önerilir</0>',
    'Passkeys need JavaScript. Use a code instead.':
      'Geçiş anahtarları JavaScript gerektirir. Bunun yerine bir kod kullanın.',
    'People may not be able to sign in with single sign-on':
      'Kişiler çoklu oturum açmayla giriş yapamayabilir',
    'People may not be able to sign in with single sign-on.':
      'Kişiler çoklu oturum açmayla giriş yapamayabilir.',
    'People sign in through your identity provider (OpenID Connect or SAML 2.0).':
      'Kişiler kimlik sağlayıcınız üzerinden giriş yapar (OpenID Connect veya SAML 2.0).',
    'People with an address at your verified domains sign in through your identity provider, with OpenID Connect or SAML 2.0: one at a time. A second factor they set up on 2earl is still asked for. Turning single sign-on off also lifts required single sign-on.':
      'Doğrulanmış alan adlarınızda adresi olan kişiler kimlik sağlayıcınız üzerinden OpenID Connect ya da SAML 2.0 ile (aynı anda biri) giriş yapar. 2earl’de kurdukları ikinci doğrulama adımı yine istenir. Çoklu oturum açmayı kapatmak zorunlu çoklu oturum açmayı da kaldırır.',
    'People without one add a passkey or an authenticator app before going on.':
      'Olmayanlar devam etmeden önce bir geçiş anahtarı ya da doğrulama uygulaması ekler.',
    'Phishing-resistant. Authenticator-app codes stop counting once someone has a passkey; recovery codes still work.':
      'Oltalamaya dayanıklı. Biri geçiş anahtarı eklediğinde doğrulama uygulaması kodları sayılmaz; kurtarma kodları çalışmaya devam eder.',
    Privacy: 'Gizlilik',
    'Prompt Share ({0})': 'Prompt Share ({0})',
    'Protect your account': 'Hesabınızı koruyun',
    'Prove your company controls it, with a DNS record.':
      'Şirketinizin onu kontrol ettiğini bir DNS kaydıyla kanıtlayın.',
    'Published by {0}': 'Yayıncı: {0}',
    'QR code for your authenticator app': 'Doğrulama uygulamanız için QR kod',
    Query: 'Sorgu',
    Reactivate: 'Yeniden etkinleştir',
    Read: 'Okuma',
    'Read and write': 'Okuma ve yazma',
    'Read your prompts and public prompts in Prompt Share':
      'Prompt Share’deki prompt’larınızı ve herkese açık prompt’ları okuma',
    'Recent activity': 'Son etkinlikler',
    'Recovery code': 'Kurtarma kodu',
    'Recovery code used': 'Kurtarma kodu kullanıldı',
    'Recovery codes': 'Kurtarma kodları',
    'Recovery codes created': 'Kurtarma kodları oluşturuldu',
    'Redirect URI': 'Yönlendirme URI’si',
    'Redirect URIs, one per line (https, or http on localhost)':
      'Yönlendirme URI’leri, her satıra bir tane (https ya da localhost üzerinde http)',
    'Reference: <0/>': 'Referans: <0/>',
    'Register app': 'Uygulama kaydet',
    'Registered apps': 'Kayıtlı uygulamalar',
    Remove: 'Kaldır',
    'Remove from staff': 'Ekipten çıkar',
    'Remove verification': 'Doğrulamayı kaldır',
    'Remove {0}': '{0} kaldır',
    'Removed a second factor': 'Bir doğrulama adımını kaldırdı',
    'Removed a way to sign in': 'Bir giriş yolunu kaldırdı',
    'Removed from an organization': 'Bir kurumdan çıkarıldı',
    'Removed from staff. They were told by email':
      'Ekipten çıkarıldı. Kendisine e-postayla bildirildi',
    'Removed from staff. They were told by email.':
      'Ekipten çıkarıldı. Kendisine e-postayla bildirildi.',
    "Removes a member the organization doesn't manage. <0/> for managed accounts: deactivate them":
      'Kurumun yönetmediği bir üyeyi çıkarır. Yönetilen hesaplarda <0/>: onları devre dışı bırakın',
    Rename: 'Yeniden adlandır',
    'Replace it before then so people can keep signing in.':
      'Kişiler giriş yapmaya devam edebilsin diye o tarihten önce değiştirin.',
    'Reply (ACS) URL': 'Yanıt (ACS) URL’si',
    Request: 'İstek',
    'Require a passkey': 'Geçiş anahtarını zorunlu tut',
    'Require a second factor': 'İkinci doğrulama adımını zorunlu tut',
    'Require single sign-on': 'Çoklu oturum açmayı zorunlu tut',
    'Reset second factor': 'İkinci adımı sıfırla',
    'Resource server credentials created': 'Kaynak sunucusu kimlik bilgileri oluşturuldu',
    'Resource server credentials revoked': 'Kaynak sunucusu kimlik bilgileri iptal edildi',
    'Resource server credentials revoked.': 'Kaynak sunucusu kimlik bilgileri iptal edildi.',
    'Resource servers': 'Kaynak sunucuları',
    Review: 'Gözden geçir',
    'Review connected apps': 'Bağlı uygulamaları gözden geçirin',
    'Review your security': 'Güvenliğinizi gözden geçirin',
    Revoke: 'İptal et',
    Role: 'Rol',
    'Role changed': 'Rol değiştirildi',
    'Role changed.': 'Rol değiştirildi.',
    'Role from directory': 'Rol dizinden',
    'Role given. They were told by email': 'Rol verildi. Kendisine e-postayla bildirildi',
    'Role given. They were told by email.': 'Rol verildi. Kendisine e-postayla bildirildi.',
    'Roles now follow your directory’s groups': 'Roller artık dizininizin gruplarını izliyor',
    'Roles now follow your directory’s groups.': 'Roller artık dizininizin gruplarını izliyor.',
    'SAML certificates refreshed from metadata': 'SAML sertifikaları meta veriden yenilendi',
    'SSO off': 'SSO kapalı',
    'SSO on': 'SSO açık',
    'SSO required': 'SSO zorunlu',
    'Safari on Android': 'Android üzerinde Safari',
    'Safari on ChromeOS': 'ChromeOS üzerinde Safari',
    'Safari on Linux': 'Linux üzerinde Safari',
    'Safari on Windows': 'Windows üzerinde Safari',
    'Safari on iPad': 'iPad üzerinde Safari',
    'Safari on iPhone': 'iPhone üzerinde Safari',
    'Safari on macOS': 'macOS üzerinde Safari',
    'Samsung Internet on Android': 'Android üzerinde Samsung Internet',
    'Samsung Internet on ChromeOS': 'ChromeOS üzerinde Samsung Internet',
    'Samsung Internet on Linux': 'Linux üzerinde Samsung Internet',
    'Samsung Internet on Windows': 'Windows üzerinde Samsung Internet',
    'Samsung Internet on iPad': 'iPad üzerinde Samsung Internet',
    'Samsung Internet on iPhone': 'iPhone üzerinde Samsung Internet',
    'Samsung Internet on macOS': 'macOS üzerinde Samsung Internet',
    Save: 'Kaydet',
    'Save rules': 'Kuralları kaydet',
    'Save single sign-on': 'Çoklu oturum açmayı kaydet',
    'Save to and read your shared sessions in Prompt Share, including ones other people can see':
      'Prompt Share’deki paylaşılan oturumlarınıza kaydetme ve onları okuma (başkalarının da görebildikleri dahil)',
    'Save your recovery codes': 'Kurtarma kodlarınızı kaydedin',
    'Saved: leave empty to keep it': 'Kaydedildi: korumak için boş bırakın',
    'Scan this code with your authenticator app. It adds 2earl and starts showing six-digit codes.':
      'Bu kodu doğrulama uygulamanızla tarayın. Uygulama 2earl’ü ekler ve altı haneli kodlar göstermeye başlar.',
    'Scheduled deletion of a managed account': 'Yönetilen bir hesabın planlı silinmesi',
    Scopes: 'Kapsamlar',
    'Second factor': 'İkinci doğrulama adımı',
    'Second factor added': 'İkinci doğrulama adımı eklendi',
    'Second factor failed': 'İkinci doğrulama adımı başarısız',
    'Second factor locked after failures': 'Başarısız denemelerden sonra ikinci adım kilitlendi',
    'Second factor locked after too many wrong codes':
      'Çok fazla yanlış koddan sonra ikinci adım kilitlendi',
    'Second factor removed': 'İkinci doğrulama adımı kaldırıldı',
    'Second factor reset': 'İkinci doğrulama adımı sıfırlandı',
    'Second factor reset. The user sets up a new one at their next sign-in':
      'İkinci doğrulama adımı sıfırlandı. Kullanıcı bir sonraki girişinde yenisini kurar',
    'Second factor reset. The user sets up a new one at their next sign-in.':
      'İkinci doğrulama adımı sıfırlandı. Kullanıcı bir sonraki girişinde yenisini kurar.',
    'Second factor used': 'İkinci doğrulama adımı kullanıldı',
    'Second factor, passkeys, session length, ways in, networks.':
      'İkinci doğrulama adımı, geçiş anahtarları, oturum süresi, giriş yolları, ağlar.',
    'Second step': 'İkinci adım',
    'Secret <0/>': 'Sır <0/>',
    Security: 'Güvenlik',
    'Security change in “{0}”': '“{0}” kurumunda güvenlik değişikliği',
    'Security log': 'Güvenlik kaydı',
    'Security log entries, for up to 90 days, no longer linked to your name or email':
      'Artık adınıza veya e-postanıza bağlı olmayan, 90 güne kadar saklanan güvenlik kaydı girişleri',
    'Security rules': 'Güvenlik kuralları',
    'Security rules saved. They apply from each person’s next request':
      'Güvenlik kuralları kaydedildi. Her kişinin bir sonraki isteğinden itibaren geçerli olur',
    'Security rules saved. They apply from each person’s next request.':
      'Güvenlik kuralları kaydedildi. Her kişinin bir sonraki isteğinden itibaren geçerli olur.',
    'See which organizations you belong to, and your role in each':
      'Hangi kurumlara ait olduğunuzu ve her birindeki rolünüzü görme',
    'See which tools are available to you': 'Kullanabileceğiniz araçları görme',
    'See your email address': 'E-posta adresinizi görme',
    'See your name': 'Adınızı görme',
    'Send a new code': 'Yeni kod gönder',
    'Send a test event': 'Deneme olayı gönder',
    'Send again': 'Yeniden gönder',
    'Send events': 'Olayları gönder',
    'Send invitation': 'Davet gönder',
    'Send me a code': 'Bana kod gönder',
    'Send me a code instead': 'Bunun yerine bana kod gönder',
    'Sends access to': 'Erişimi şuraya gönderir',
    'Sessions last': 'Oturum süresi',
    'Set security rules': 'Güvenlik kurallarını belirleyin',
    'Set up': 'Kuruldu',
    'Set up a second factor': 'İkinci doğrulama adımı kurun',
    'Set up an authenticator app': 'Doğrulama uygulaması kurun',
    'Set up organization': 'Kurumu kur',
    'Set up the organization': 'Kurumu kurun',
    'Set up your organization': 'Kurumunuzu kurun',
    'Set up your organization on 2earl': '2earl’de kurumunuzu kurun',
    'Set up {0} for your company': 'Şirketiniz için {0} kurumunu kurun',
    'Set up “{0}”': '“{0}” kurumunu kurun',
    'Set up “{0}” on 2earl': '2earl’de “{0}” kurumunu kurun',
    Settings: 'Ayarlar',
    Setup: 'Kurulum',
    'Setup paused': 'Kurulum duraklatıldı',
    Show: 'Göster',
    'Show all': 'Tümünü göster',
    'Shown to apps you allow and to organizations you join. Leave it empty to show only your address':
      'İzin verdiğiniz uygulamalara ve katıldığınız kurumlara gösterilir. Yalnızca adresinizin görünmesi için boş bırakın',
    'Shown to apps you allow and to organizations you join. Leave it empty to show only your address.':
      'İzin verdiğiniz uygulamalara ve katıldığınız kurumlara gösterilir. Yalnızca adresinizin görünmesi için boş bırakın.',
    'Sign in': 'Giriş yap',
    'Sign in again': 'Yeniden giriş yapın',
    'Sign in again as usual; apps you use need to be connected again. If you didn’t ask for this, write to legal@2earl.com.':
      'Her zamanki gibi yeniden giriş yapın; kullandığınız uygulamaların yeniden bağlanması gerekir. Bunu siz istemediyseniz legal@2earl.com adresine yazın.',
    'Sign in again to continue. It keeps someone who finds your browser signed in from changing your account.':
      'Devam etmek için yeniden giriş yapın. Bu, tarayıcınızı oturumu açık bulan birinin hesabınızı değiştirmesini önler.',
    'Sign in another way': 'Başka bir yolla giriş yapın',
    'Sign in in the same browser': 'Aynı tarayıcıda giriş yapın',
    'Sign in on a device': 'Bir cihazda giriş yapın',
    'Sign in once. Decide which apps may act for you, and take it back at any time.':
      'Bir kez giriş yapın. Hangi uygulamaların sizin adınıza işlem yapabileceğine karar verin ve istediğiniz zaman geri alın.',
    'Sign in or create your account': 'Giriş yapın ya da hesabınızı oluşturun',
    'Sign in to Prompt Share': 'Prompt Share’e giriş yapın',
    'Sign in to Emanet Kurumsal for your organization':
      'Kuruluşunuz adına Emanet Kurumsal’a giriş yapın',
    'Sign in to Emanet Saha as a field agent': 'Emanet Saha’ya saha görevlisi olarak giriş yapın',
    'Sign in to Emanet Merkez as 2earl staff': 'Emanet Merkez’e 2earl personeli olarak giriş yapın',
    'Sign in to the 2earl KYC console': '2earl KYC konsoluna giriş yapın',
    'Start identity verifications in 2earl KYC for your organization':
      'Kurumunuz adına 2earl KYC’de kimlik doğrulaması başlatma',
    'See the status of your organization’s identity verifications':
      'Kurumunuzun kimlik doğrulamalarının durumunu görme',
    'See the identity details of people your organization verified':
      'Kurumunuzun doğruladığı kişilerin kimlik bilgilerini görme',
    'See the photos taken during your organization’s verifications':
      'Kurumunuzun doğrulamaları sırasında çekilen fotoğrafları görme',
    'Delete verification data your organization holds in 2earl KYC':
      'Kurumunuzun 2earl KYC’deki doğrulama verilerini silme',
    'Change your organization’s KYC workflows and webhooks':
      'Kurumunuzun KYC iş akışlarını ve webhook’larını değiştirme',
    'See your organization’s KYC usage, plan and statements':
      'Kurumunuzun KYC kullanımını, planını ve hesap dökümlerini görme',
    'Sign in with': 'Giriş yöntemi',
    'Sign in with SSO': 'SSO ile giriş yapın',
    'Sign in with a passkey': 'Geçiş anahtarıyla giriş yapın',
    'Sign in with an email address': 'Bir e-posta adresiyle giriş yapın',
    'Sign in with email': 'E-postayla giriş yapın',
    'Sign in with single sign-on': 'Çoklu oturum açmayla giriş yapın',
    'Sign in with your organization': 'Kurumunuzla giriş yapın',
    'Sign in with your organization (SSO)': 'Kurumunuzla giriş yapın (SSO)',
    'Sign out': 'Çıkış yap',
    'Sign out all other devices': 'Diğer tüm cihazlarda oturumu kapat',
    'Sign out everywhere': 'Her yerde oturumu kapat',
    'Sign out of 2earl?': '2earl’den çıkış yapılsın mı?',
    'Sign you in with your 2earl account, with an ID only this app gets':
      'Yalnızca bu uygulamanın aldığı bir kimlikle 2earl hesabınızla girişinizi yapma',
    'Sign {0} out everywhere': '{0} hesabının tüm oturumlarını kapat',
    'Sign-in': 'Giriş',
    'Sign-in &amp; security': 'Giriş ve güvenlik',
    'Sign-in URL (HTTP-Redirect)': 'Giriş URL’si (HTTP-Redirect)',
    'Sign-in didn’t complete': 'Giriş tamamlanmadı',
    'Sign-in failed': 'Giriş başarısız',
    'Sign-in is paused for this network for a minute. Wait, then try again.':
      'Bu ağ için giriş bir dakikalığına durduruldu. Bekleyin, sonra yeniden deneyin.',
    'Sign-in link for your app dashboard': 'Uygulama panonuz için giriş bağlantısı',
    'Sign-in method added': 'Giriş yöntemi eklendi',
    'Sign-in method removed': 'Giriş yöntemi kaldırıldı',
    'Sign-in refused (not invited)': 'Giriş reddedildi (davetli değil)',
    'Sign-in started': 'Giriş başladı',
    'Sign-in stopped': 'Giriş durduruldu',
    'Sign-up': 'Kayıt',
    'Sign-up is by invitation for now. If you were invited, use the Google account or the address the invitation was for.':
      'Kayıt şimdilik davetle. Davet edildiyseniz davetin yapıldığı Google hesabını ya da adresi kullanın.',
    'Sign-up is by invitation for now. Use the Google account or the address you were invited with.':
      'Kayıt şimdilik davetle. Davet edildiğiniz Google hesabını ya da adresi kullanın.',
    'Sign-up is closed. New accounts need an invitation':
      'Kayıt kapalı. Yeni hesaplar için davet gerekir',
    'Sign-up is closed. New accounts need an invitation.':
      'Kayıt kapalı. Yeni hesaplar için davet gerekir.',
    'Sign-up is open. Anyone can create an account': 'Kayıt açık. Herkes hesap oluşturabilir',
    'Sign-up is open. Anyone can create an account.': 'Kayıt açık. Herkes hesap oluşturabilir.',
    'Sign-up switched': 'Kayıt modu değiştirildi',
    Signature: 'İmza',
    'Signed in': 'Giriş yaptı',
    'Signed in a device with a code': 'Bir cihazda kodla giriş yaptı',
    'Signed in on a device': 'Bir cihazda giriş yapıldı',
    'AI agent asked for access': 'Bir yapay zekâ ajanı erişim istedi',
    'This code was made for a different email address. Sign in with that address, then enter the code again.':
      'Bu kod başka bir e-posta adresi için oluşturuldu. O adresle giriş yapın, sonra kodu yeniden girin.',
    'Signed in with Google': 'Google ile giriş yaptı',
    'Signed in with a passkey': 'Geçiş anahtarıyla giriş yaptı',
    'Signed in with an email code': 'E-posta koduyla giriş yaptı',
    'Signed in with your organization’s sign-in (SSO)':
      'Kurumunuzun giriş hizmetiyle (SSO) giriş yaptı',
    'Signed in with {0}': '{0} ile giriş yaptı',
    'Signed in {0} with {1}': '{0} tarihinde {1} ile giriş yapıldı',
    'Signed out': 'Çıkış yapıldı',
    'Signed out a device': 'Bir cihazın oturumunu kapattı',
    'Signed out everywhere and disconnected from their apps. They were told by email':
      'Her yerde oturumu kapatıldı ve uygulamalarının bağlantısı kesildi. Kendisine e-postayla bildirildi',
    'Signed out everywhere and disconnected from their apps. They were told by email.':
      'Her yerde oturumu kapatıldı ve uygulamalarının bağlantısı kesildi. Kendisine e-postayla bildirildi.',
    'Signed out everywhere. Its sessions ended and its apps lost access; it can sign in again':
      'Her yerde oturum kapatıldı. Oturumları sona erdi ve uygulamaları erişimini kaybetti; yeniden giriş yapabilir',
    'Signed out everywhere. Its sessions ended and its apps lost access; it can sign in again.':
      'Her yerde oturum kapatıldı. Oturumları sona erdi ve uygulamaları erişimini kaybetti; yeniden giriş yapabilir.',
    'Signed out other devices': 'Diğer cihazlarda oturum kapatıldı',
    'Signed-in devices': 'Oturumu açık cihazlar',
    'Signing certificate (PEM or base64)': 'İmzalama sertifikası (PEM veya base64)',
    'Signing certificate (PEM or base64) <0>Expires {0}</0>':
      'İmzalama sertifikası (PEM veya base64) <0>Bitiş {0}</0>',
    'Signing out a device doesn’t disconnect apps: they keep their access until you disconnect them under <0>Connected apps</0>.':
      'Bir cihazın oturumunu kapatmak uygulamaların bağlantısını kesmez: <0>Bağlı uygulamalar</0> altında bağlantılarını kesene kadar erişimlerini korurlar.',
    'Signs a managed account out everywhere: sessions and app access end, the account stays active. <0/> otherwise':
      'Yönetilen bir hesabın tüm oturumlarını kapatır: oturumlar ve uygulama erişimi sona erer, hesap etkin kalır. Aksi halde <0/>',
    'Single sign-on': 'Çoklu oturum açma',
    'Single sign-on expires soon': 'Çoklu oturum açmanın süresi yakında doluyor',
    'Single sign-on is always allowed while it’s on.':
      'Çoklu oturum açma, açıkken her zaman izinlidir.',
    'Single sign-on isn’t on': 'Çoklu oturum açma açık değil',
    'Single sign-on needs attention': 'Çoklu oturum açma ilgi bekliyor',
    'Single sign-on saved': 'Çoklu oturum açma kaydedildi',
    'Single sign-on saved.': 'Çoklu oturum açma kaydedildi.',
    'Single sign-on settings saved': 'Çoklu oturum açma ayarları kaydedildi',
    'Six-digit codes from an app such as Google Authenticator, Microsoft Authenticator, 1Password or Aegis.':
      'Google Authenticator, Microsoft Authenticator, 1Password veya Aegis gibi bir uygulamadan altı haneli kodlar.',
    Someone: 'Biri',
    'Something went wrong': 'Bir şeyler ters gitti',
    'Something went wrong on our side': 'Bizim tarafımızda bir şeyler ters gitti',
    'Something went wrong on our side, and no code was sent. Try again in a minute, or continue with Google.':
      'Bizim tarafımızda bir şeyler ters gitti ve kod gönderilmedi. Bir dakika sonra yeniden deneyin ya da Google ile devam edin.',
    'Something went wrong on our side. Your apps may already be disconnected, but your account still exists. Try again in a minute':
      'Bizim tarafımızda bir şeyler ters gitti. Uygulamalarınızın bağlantısı kesilmiş olabilir, ama hesabınız hâlâ duruyor. Bir dakika sonra yeniden deneyin',
    'Something went wrong on our side. Your apps may already be disconnected, but your account still exists. Try again in a minute.':
      'Bizim tarafımızda bir şeyler ters gitti. Uygulamalarınızın bağlantısı kesilmiş olabilir, ama hesabınız hâlâ duruyor. Bir dakika sonra yeniden deneyin.',
    Staff: 'Ekip',
    'Staff accounts are managed by the owner.': 'Ekip hesaplarını sahip yönetir.',
    'Staff role given': 'Ekip rolü verildi',
    'Staff role removed': 'Ekip rolü kaldırıldı',
    Start: 'Başlangıç',
    'Start again': 'Yeniden başlayın',
    'Start again here': 'Buradan yeniden başlayın',
    'Start again on your device to get a new code':
      'Yeni bir kod almak için cihazınızda yeniden başlayın',
    'Start again on your device to get a new code.':
      'Yeni bir kod almak için cihazınızda yeniden başlayın.',
    Status: 'Durum',
    'Stay signed in': 'Oturum açık kalsın',
    'Stop managing': 'Yönetmeyi bırak',
    'Stream removed. Nothing more is sent': 'Akış kaldırıldı. Artık hiçbir şey gönderilmez',
    'Stream removed. Nothing more is sent.': 'Akış kaldırıldı. Artık hiçbir şey gönderilmez.',
    'Stream saved. New events go out within a minute.':
      'Akış kaydedildi. Yeni olaylar bir dakika içinde gönderilir.',
    'Stream to your security monitoring': 'Güvenlik izleme sisteminize akışla aktarın',
    Support: 'Destek',
    Suspend: 'Askıya al',
    Suspended: 'Askıya alındı',
    'Teams you belong to. Everyone keeps their own account; an organization shows who belongs to it and with which role.':
      'Ait olduğunuz ekipler. Herkes kendi hesabını korur; bir kurum kimlerin ona hangi rolle ait olduğunu gösterir.',
    Terms: 'Koşullar',
    'Test event delivered (HTTP {0})': 'Deneme olayı iletildi (HTTP {0})',
    'Test event delivered (HTTP {0}).': 'Deneme olayı iletildi (HTTP {0}).',
    'That Google account belongs to another 2earl account':
      'Bu Google hesabı başka bir 2earl hesabına ait',
    'That account is managed by an organization. Staff need an account of their own':
      'Bu hesap bir kurum tarafından yönetiliyor. Ekip üyelerinin kendilerine ait bir hesabı olmalı',
    'That account is managed by an organization. Staff need an account of their own.':
      'Bu hesap bir kurum tarafından yönetiliyor. Ekip üyelerinin kendilerine ait bir hesabı olmalı.',
    'That account is suspended. Reactivate it first':
      'Bu hesap askıya alındı. Önce yeniden etkinleştirin',
    'That account is suspended. Reactivate it first.':
      'Bu hesap askıya alındı. Önce yeniden etkinleştirin.',
    'That address already belongs to a member.': 'Bu adres zaten bir üyeye ait.',
    'That address already has an invitation waiting. Send it again instead.':
      'Bu adresin bekleyen bir daveti var. Bunun yerine onu yeniden gönderin.',
    'That address already has an open invitation. Withdraw it to send a new one.':
      'Bu adresin açık bir daveti var. Yenisini göndermek için onu geri alın.',
    'That address belongs to another 2earl account': 'Bu adres başka bir 2earl hesabına ait',
    'That address is already invited': 'Bu adres zaten davet edildi',
    'That address is already invited.': 'Bu adres zaten davet edildi.',
    'That address is your only way to sign in. Add another one first: a different email address, or a Google account.':
      'Bu adres tek giriş yolunuz. Önce bir tane daha ekleyin: farklı bir e-posta adresi ya da bir Google hesabı.',
    'That code didn’t match. Check the app shows 2earl and enter its current code.':
      'Kod eşleşmedi. Uygulamanın 2earl’ü gösterdiğinden emin olun ve güncel kodunu girin.',
    'That code didn’t work. Enter the current code from your app.':
      'Kod çalışmadı. Uygulamanızdaki güncel kodu girin.',
    'That code isn’t right. {0} tries left.': 'Kod doğru değil. {0} deneme hakkınız kaldı.',
    'That code isn’t right. {0} try left.': 'Kod doğru değil. {0} deneme hakkınız kaldı.',
    'That code isn’t valid or has expired. Check it on your device, or start again there.':
      'Kod geçerli değil ya da süresi dolmuş. Cihazınızda denetleyin ya da orada yeniden başlayın.',
    'That code no longer works': 'Bu kod artık çalışmıyor',
    'That device is signed out': 'O cihazın oturumu kapatıldı',
    'That device is signed out.': 'O cihazın oturumu kapatıldı.',
    'That domain isn’t on this organization': 'Bu alan adı bu kurumda değil',
    'That domain isn’t on this organization.': 'Bu alan adı bu kurumda değil.',
    'That group no longer exists': 'Bu grup artık yok',
    'That group no longer exists.': 'Bu grup artık yok.',
    'That invitation no longer exists': 'Bu davet artık yok',
    'That invitation no longer exists.': 'Bu davet artık yok.',
    'That invitation was sent in the last 10 minutes, or isn’t waiting any more.':
      'Bu davet son 10 dakika içinde gönderildi ya da artık beklemiyor.',
    'That organization no longer exists': 'Bu kurum artık yok',
    'That organization no longer exists.': 'Bu kurum artık yok.',
    'That passkey didn’t work. Try again': 'Bu geçiş anahtarı çalışmadı. Yeniden deneyin',
    'That passkey didn’t work. Try again.': 'Bu geçiş anahtarı çalışmadı. Yeniden deneyin.',
    'That person is no longer a member': 'Bu kişi artık üye değil',
    'That person is no longer a member.': 'Bu kişi artık üye değil.',
    'That person is no longer on staff.': 'Bu kişi artık ekipte değil.',
    'That recovery code didn’t work, or was already used.':
      'Bu kurtarma kodu çalışmadı ya da zaten kullanıldı.',
    'That user no longer exists': 'Bu kullanıcı artık yok',
    'That user no longer exists.': 'Bu kullanıcı artık yok.',
    'That’s you: the owner already has every permission':
      'Bu sizsiniz: sahibin zaten her yetkisi var',
    'That’s you: the owner already has every permission.':
      'Bu sizsiniz: sahibin zaten her yetkisi var.',
    'The 2earl account and everything in it are deleted now, in every 2earl service, and every connected app loses access. It can’t be restored. Deactivating keeps the account instead.':
      '2earl hesabı ve içindeki her şey her 2earl hizmetinde şimdi silinir ve her bağlı uygulama erişimini kaybeder. Geri getirilemez. Devre dışı bırakmak ise hesabı korur.',
    'The API key “{0}” made {1} ({2}) an admin in “{3}”.':
      '“{0}” API anahtarı, “{3}” kurumunda {1} ({2}) kişisini yönetici yaptı.',
    'The API key “{0}” made {1} ({2}) an admin.':
      '“{0}” API anahtarı {1} ({2}) kişisini yönetici yaptı.',
    'The API key “{0}” {1} in “{2}”': '“{0}” API anahtarı, “{2}” kurumunda: {1}',
    'The API key “{0}” {1} in “{2}”.': '“{0}” API anahtarı, “{2}” kurumunda: {1}.',
    'The OpenID Connect client secret for “{0}” expired on {1}. People may not be able to sign in with single sign-on':
      '“{0}” kurumunun OpenID Connect istemci sırrının süresi {1} tarihinde doldu. Kişiler çoklu oturum açmayla giriş yapamayabilir',
    'The OpenID Connect client secret for “{0}” expired on {1}. People may not be able to sign in with single sign-on.':
      '“{0}” kurumunun OpenID Connect istemci sırrının süresi {1} tarihinde doldu. Kişiler çoklu oturum açmayla giriş yapamayabilir.',
    'The OpenID Connect client secret for “{0}” expires on {1}.':
      '“{0}” kurumunun OpenID Connect istemci sırrının süresi {1} tarihinde doluyor.',
    'The TXT record isn’t there yet. DNS changes can take a while to appear; check again later.':
      'TXT kaydı henüz orada değil. DNS değişikliklerinin görünmesi biraz sürebilir; daha sonra yeniden denetleyin.',
    'The account couldn’t be deleted. Nothing changed; try again':
      'Hesap silinemedi. Hiçbir şey değişmedi; yeniden deneyin',
    'The account couldn’t be deleted. Nothing changed; try again.':
      'Hesap silinemedi. Hiçbir şey değişmedi; yeniden deneyin.',
    'The admin area opens only after you confirm it’s you with a passkey or authenticator app.':
      'Yönetim alanı ancak kimliğinizi bir geçiş anahtarı veya doğrulama uygulamasıyla doğruladıktan sonra açılır.',
    'The app sent an authorization request 2earl can’t accept, so nothing was shared. Return to the app and try connecting again; if it keeps happening, the app needs fixing.':
      'Uygulama 2earl’ün kabul edemeyeceği bir yetkilendirme isteği gönderdi, bu yüzden hiçbir şey paylaşılmadı. Uygulamaya dönün ve yeniden bağlanmayı deneyin; devam ederse uygulamanın düzeltilmesi gerekir.',
    'The app’s client ID, or its https client metadata URL':
      'Uygulamanın istemci kimliği ya da https istemci meta veri URL’si',
    'The app’s published details could not be loaded or are invalid, so nothing was shared. Try again later':
      'Uygulamanın yayımladığı bilgiler yüklenemedi ya da geçersiz, bu yüzden hiçbir şey paylaşılmadı. Daha sonra yeniden deneyin',
    'The app’s published details could not be loaded or are invalid, so nothing was shared. Try again later.':
      'Uygulamanın yayımladığı bilgiler yüklenemedi ya da geçersiz, bu yüzden hiçbir şey paylaşılmadı. Daha sonra yeniden deneyin.',
    'The code and the link work once, for 10 minutes.':
      'Kod ve bağlantı bir kez ve 10 dakika boyunca çalışır.',
    'The confirmation expired, was cancelled, or you signed out in between. Try again from your account page':
      'Onayın süresi doldu, iptal edildi ya da arada çıkış yaptınız. Hesap sayfanızdan yeniden deneyin',
    'The confirmation expired, was cancelled, or you signed out in between. Try again from your account page.':
      'Onayın süresi doldu, iptal edildi ya da arada çıkış yaptınız. Hesap sayfanızdan yeniden deneyin.',
    'The consent page shows these as verified instead of “This app named itself”. Verify only apps whose publisher you have checked.':
      'Onay sayfası bunları “Bu uygulama kendine bu adı verdi” yerine doğrulanmış olarak gösterir. Yalnızca yayıncısını kontrol ettiğiniz uygulamaları doğrulayın.',
    'The earlier recovery codes no longer work': 'Önceki kurtarma kodları artık çalışmıyor',
    'The earlier recovery codes no longer work.': 'Önceki kurtarma kodları artık çalışmıyor.',
    'The identity provider’s signing certificate for “{0}” expired on {1}. People may not be able to sign in with single sign-on':
      '“{0}” kurumunun kimlik sağlayıcı imzalama sertifikasının süresi {1} tarihinde doldu. Kişiler çoklu oturum açmayla giriş yapamayabilir',
    'The identity provider’s signing certificate for “{0}” expired on {1}. People may not be able to sign in with single sign-on.':
      '“{0}” kurumunun kimlik sağlayıcı imzalama sertifikasının süresi {1} tarihinde doldu. Kişiler çoklu oturum açmayla giriş yapamayabilir.',
    'The identity provider’s signing certificate for “{0}” expires on {1}.':
      '“{0}” kurumunun kimlik sağlayıcı imzalama sertifikasının süresi {1} tarihinde doluyor.',
    'The invitation works for 7 days, and only for this address. If you don’t know who sent it, you can ignore this email.':
      'Davet 7 gün boyunca ve yalnızca bu adres için geçerlidir. Kimin gönderdiğini bilmiyorsanız bu e-postayı yok sayabilirsiniz.',
    'The invitation works until {0}, and only for this address. If you weren’t expecting it, you can ignore this email.':
      'Davet {0} tarihine kadar ve yalnızca bu adres için geçerlidir. Beklemiyorduysanız bu e-postayı yok sayabilirsiniz.',
    'The last 30 days. If you see something you didn’t do, sign out the device under <0>Devices</0>, then add a second factor.':
      'Son 30 gün. Yapmadığınız bir şey görürseniz <0>Cihazlar</0> altında o cihazın oturumunu kapatın, ardından ikinci bir doğrulama adımı ekleyin.',
    'The latest 200 events of the last 90 days, newest first. The sign-ins and security changes of accounts your organization manages are included.':
      'Son 90 günün en son 200 olayı, en yenisi önce. Kurumunuzun yönettiği hesapların girişleri ve güvenlik değişiklikleri dahildir.',
    'The latest 200 events, times in UTC. Entries are kept for 90 days.':
      'En son 200 olay, zamanlar UTC. Girişler 90 gün saklanır.',
    'The link works for 7 days, for that address only. Owners are made from members once they’ve joined.':
      'Bağlantı 7 gün boyunca, yalnızca o adres için çalışır. Sahipler, katıldıktan sonra üyeler arasından belirlenir.',
    'The metadata URL answered {0}.': 'Meta veri adresi {0} yanıtını verdi.',
    'The metadata URL must be an https URL.': 'Meta veri adresi bir https URL’si olmalıdır.',
    'The metadata couldn’t be read: {0}': 'Meta veri okunamadı: {0}',
    'The name you typed doesn’t match. Nothing was deleted.':
      'Yazdığınız ad eşleşmiyor. Hiçbir şey silinmedi.',
    'The next signing certificate isn’t one: paste it as PEM or base64, or leave it empty.':
      'Sonraki imzalama sertifikası geçerli değil: PEM veya base64 olarak yapıştırın ya da boş bırakın.',
    'The organization API': 'Kurum API’si',
    'The organization manages this account: deactivate it instead of removing it.':
      'Bu hesabı kurum yönetiyor: çıkarmak yerine devre dışı bırakın.',
    'The organization sees in its activity that 2earl staff opened this page (not who).':
      'Kurum, etkinlik kaydında bu sayfayı 2earl ekibinin açtığını görür (kimin açtığını değil).',
    'The organization “{0}” proved it controls {1} and now manages the 2earl accounts there.':
      '“{0}” kurumu {1} alan adını kontrol ettiğini kanıtladı ve artık oradaki 2earl hesaplarını yönetiyor.',
    'The organization “{0}”, which has no other members': 'Başka üyesi olmayan “{0}” kurumu',
    "The organization's audit log, <0>oldest first</0>, from the last 90 days: everything that names the organization, and everything the accounts it manages did.":
      'Kurumun son 90 günlük denetim kaydı, <0>en eskisi önce</0>: kurumu belirten her şey ve yönettiği hesapların yaptığı her şey.',
    'The organization, its {0} memberships and its open invitations are deleted now, and 2earl services are told to delete what they keep for it. It can’t be restored. Everyone keeps their own 2earl account.':
      'Kurum, {0} üyeliği ve açık davetleri şimdi silinir ve 2earl hizmetlerine onun için tuttuklarını silmeleri bildirilir. Geri getirilemez. Herkes kendi 2earl hesabını korur.',
    'The passkey couldn’t be verified. Try again': 'Geçiş anahtarı doğrulanamadı. Yeniden deneyin',
    'The passkey couldn’t be verified. Try again.':
      'Geçiş anahtarı doğrulanamadı. Yeniden deneyin.',
    'The sign-in link expired, was already used, or was cancelled. Start again to get a new one.':
      'Giriş bağlantısının süresi doldu, zaten kullanıldı ya da iptal edildi. Yenisini almak için yeniden başlayın.',
    'The test wasn’t accepted: {0}': 'Deneme kabul edilmedi: {0}',
    'The work email address': 'İş e-posta adresi',
    'There’s no passkey on this account': 'Bu hesapta geçiş anahtarı yok',
    'There’s no passkey on this account.': 'Bu hesapta geçiş anahtarı yok.',
    'There’s nothing at this address': 'Bu adreste bir şey yok',
    'These aren’t network ranges (or are wider than /8 or /16): {0}.':
      'Bunlar ağ aralığı değil (ya da /8 veya /16’dan geniş): {0}.',
    'They already have that role': 'Zaten bu role sahip',
    'They already have that role.': 'Zaten bu role sahip.',
    'This account can’t sign in': 'Bu hesap giriş yapamıyor',
    'This account can’t sign in yet': 'Bu hesap henüz giriş yapamıyor',
    'This account is suspended. If you think that’s a mistake, write to us through the contact form on 2earl.com':
      'Bu hesap askıya alındı. Bunun bir hata olduğunu düşünüyorsanız 2earl.com’daki iletişim formuyla bize yazın',
    'This account is suspended. If you think that’s a mistake, write to us through the contact form on 2earl.com.':
      'Bu hesap askıya alındı. Bunun bir hata olduğunu düşünüyorsanız 2earl.com’daki iletişim formuyla bize yazın.',
    'This address already has an account': 'Bu adresin zaten bir hesabı var',
    'This app couldn’t be checked': 'Bu uygulama denetlenemedi',
    'This app named itself. 2earl has not verified who runs it.':
      'Bu uygulama adını kendisi verdi. 2earl onu kimin işlettiğini doğrulamadı.',
    'This approval page has expired': 'Bu onay sayfasının süresi doldu',
    'This app’s request isn’t valid': 'Bu uygulamanın isteği geçerli değil',
    'This device': 'Bu cihaz',
    'This invitation no longer works': 'Bu davet artık geçerli değil',
    'This invitation works until {0}, once.': 'Bu davet {0} tarihine kadar, bir kez geçerli.',
    'This invitation works until {0}.': 'Bu davet {0} tarihine kadar geçerli.',
    'This is the last email you get from us about this account.':
      'Bu hesapla ilgili bizden aldığınız son e-posta budur.',
    'This is the only device signed in.': 'Oturumu açık tek cihaz bu.',
    'This organization doesn’t manage that account.': 'Bu kurum o hesabı yönetmiyor.',
    'This organization doesn’t sign people in with single sign-on on 2earl. Sign in another way, or ask its admins.':
      'Bu kurum 2earl’de kişilerin çoklu oturum açmayla giriş yapmasını sağlamıyor. Başka bir yolla giriş yapın ya da yöneticilerine sorun.',
    'This organization has reached its limit: 1,000 members and invitations, or 100 open invitations':
      'Bu kurum sınırına ulaştı: 1.000 üye ve davet ya da 100 açık davet',
    'This organization has reached its limit: 1,000 members and invitations, or 100 open invitations.':
      'Bu kurum sınırına ulaştı: 1.000 üye ve davet ya da 100 açık davet.',
    'This organization has two tokens. Revoke one first':
      'Bu kurumun iki token’ı var. Önce birini iptal edin',
    'This organization has two tokens. Revoke one first.':
      'Bu kurumun iki token’ı var. Önce birini iptal edin.',
    'This organization is suspended by 2earl. Nothing in it can be changed, and 2earl services don’t see it. Write to us through the contact form on 2earl.com if you think that’s a mistake.':
      'Bu kurum 2earl tarafından askıya alındı. İçindeki hiçbir şey değiştirilemez ve 2earl hizmetleri onu görmez. Bunun bir hata olduğunu düşünüyorsanız 2earl.com’daki iletişim formuyla bize yazın.',
    'This organization is suspended.': 'Bu kurum askıya alındı.',
    'This organization manages your account, so you can’t leave it. Ask its admins.':
      'Bu kurum hesabınızı yönettiği için ondan ayrılamazsınız. Yöneticilerine sorun.',
    'This passkey is already registered': 'Bu geçiş anahtarı zaten kayıtlı',
    'This passkey is already registered.': 'Bu geçiş anahtarı zaten kayıtlı.',
    'This passkey isn’t on a 2earl account. Sign in another way, then add it under Security':
      'Bu geçiş anahtarı bir 2earl hesabında değil. Başka bir yolla giriş yapın, ardından Güvenlik altında ekleyin',
    'This passkey isn’t on a 2earl account. Sign in another way, then add it under Security.':
      'Bu geçiş anahtarı bir 2earl hesabında değil. Başka bir yolla giriş yapın, ardından Güvenlik altında ekleyin.',
    'This request expired. Try again': 'Bu isteğin süresi doldu. Yeniden deneyin',
    'This request expired. Try again.': 'Bu isteğin süresi doldu. Yeniden deneyin.',
    'This request has expired': 'Bu isteğin süresi doldu',
    'Tick the box to confirm the deletion.': 'Silmeyi onaylamak için kutuyu işaretleyin.',
    'Tick the box to confirm.': 'Onaylamak için kutuyu işaretleyin.',
    Time: 'Zaman',
    'Time (UTC)': 'Zaman (UTC)',
    'To change your own membership, use Leave below, or ask another owner.':
      'Kendi üyeliğinizi değiştirmek için aşağıdaki Ayrıl’ı kullanın ya da başka bir sahibe sorun.',
    'To follow the log, store <0/> and ask again with it; with no new events the same cursor comes back. Events of the last few seconds appear on the next call.':
      'Kaydı izlemek için <0/> değerini saklayın ve onunla yeniden sorun; yeni olay yoksa aynı imleç döner. Son birkaç saniyenin olayları bir sonraki çağrıda görünür.',
    'To manage accounts, accept the data processing terms: you decide over them.':
      'Hesapları yönetmek için veri işleme koşullarını kabul edin: onlar hakkında siz karar verirsiniz.',
    'To set one up for your company, write to us through the contact form on 2earl.com. To join an organization that exists, ask one of its owners or admins to invite you.':
      'Şirketiniz için bir kurum kurmak isterseniz 2earl.com’daki iletişim formuyla bize yazın. Var olan bir kuruma katılmak için sahiplerinden ya da yöneticilerinden birinden sizi davet etmesini isteyin.',
    'Token revoked. Your directory can no longer use it':
      'Token iptal edildi. Dizininiz artık onu kullanamaz',
    'Token revoked. Your directory can no longer use it.':
      'Token iptal edildi. Dizininiz artık onu kullanamaz.',
    'Too many attempts from this network. Wait a minute':
      'Bu ağdan çok fazla deneme. Bir dakika bekleyin',
    'Too many attempts from this network. Wait a minute, then try again':
      'Bu ağdan çok fazla deneme. Bir dakika bekleyin, sonra yeniden deneyin',
    'Too many attempts from this network. Wait a minute, then try again.':
      'Bu ağdan çok fazla deneme. Bir dakika bekleyin, sonra yeniden deneyin.',
    'Too many attempts from this network. Wait a minute.':
      'Bu ağdan çok fazla deneme. Bir dakika bekleyin.',
    'Too many codes for now': 'Şimdilik çok fazla kod',
    'Too many failed attempts. Try again later':
      'Çok fazla başarısız deneme. Daha sonra yeniden deneyin',
    'Too many failed attempts. Try again later.':
      'Çok fazla başarısız deneme. Daha sonra yeniden deneyin.',
    'Too many invitations are waiting (200). Withdraw some first':
      'Çok fazla bekleyen davet var (200). Önce bazılarını geri alın',
    'Too many invitations are waiting (200). Withdraw some first.':
      'Çok fazla bekleyen davet var (200). Önce bazılarını geri alın.',
    'Too many sign-in attempts': 'Çok fazla giriş denemesi',
    'Too many tries. Wait a minute': 'Çok fazla deneme. Bir dakika bekleyin',
    'Too many tries. Wait a minute.': 'Çok fazla deneme. Bir dakika bekleyin.',
    'Too many wrong codes. Try again after {0} UTC.':
      'Çok fazla yanlış kod. {0} UTC’den sonra yeniden deneyin.',
    'Try again': 'Yeniden deneyin',
    'Try another account': 'Başka bir hesap deneyin',
    'Turn on': 'Aç',
    'Turn on single sign-on below first.': 'Önce aşağıdan çoklu oturum açmayı açın.',
    'Turn on single sign-on first': 'Önce çoklu oturum açmayı açın',
    'Turn on single sign-on first.': 'Önce çoklu oturum açmayı açın.',
    'Turned on': 'Açıldı',
    'Type the organization’s name to confirm': 'Onaylamak için kurumun adını yazın',
    'Unknown action': 'Bilinmeyen işlem',
    'Unknown action.': 'Bilinmeyen işlem.',
    'Until you choose, your account works only for this. You can also <0>download your data</0> or <1>delete your account</1>.':
      'Siz seçene kadar hesabınız yalnızca bunun için çalışır. Ayrıca <0>verilerinizi indirebilir</0> ya da <1>hesabınızı silebilirsiniz</1>.',
    'Up to {0} keys. Every change made with a key is in the activity, with the key’s ID.':
      'En fazla {0} anahtar. Bir anahtarla yapılan her değişiklik, anahtarın kimliğiyle birlikte etkinlik kaydındadır.',
    'Up to two tokens, so you can rotate: create the new one, put it in your directory, then revoke the old one.':
      'Değiştirebilmeniz için en fazla iki token: yenisini oluşturun, dizininize koyun, ardından eskisini iptal edin.',
    'Use 1 to 60 characters, without links or web addresses.':
      'Bağlantı veya web adresi olmadan 1 ile 60 arasında karakter kullanın.',
    'Use a different address, or Google': 'Farklı bir adres ya da Google kullanın',
    'Use a passkey': 'Geçiş anahtarı kullan',
    'Use a recovery code': 'Kurtarma kodu kullan',
    'Use code': 'Kodu kullan',
    'Use your own tenant’s issuer: https://login.microsoftonline.com/&lt;tenant ID&gt;/v2.0.':
      'Kendi kiracınızın yayıncısını kullanın: https://login.microsoftonline.com/&lt;kiracı kimliği&gt;/v2.0.',
    'Used a recovery code': 'Bir kurtarma kodu kullandı',
    'User deleted': 'Kullanıcı silindi',
    'User reactivated': 'Kullanıcı yeniden etkinleştirildi',
    'User reactivated.': 'Kullanıcı yeniden etkinleştirildi.',
    'User signed out everywhere by staff':
      'Kullanıcının oturumları ekip tarafından her yerde kapatıldı',
    'User suspended': 'Kullanıcı askıya alındı',
    'User suspended, signed out and disconnected from their apps':
      'Kullanıcı askıya alındı, oturumları kapatıldı ve uygulamalarının bağlantısı kesildi',
    'User suspended, signed out and disconnected from their apps.':
      'Kullanıcı askıya alındı, oturumları kapatıldı ve uygulamalarının bağlantısı kesildi.',
    Users: 'Kullanıcılar',
    'Verification removed': 'Doğrulama kaldırıldı',
    'Verification removed.': 'Doğrulama kaldırıldı.',
    Verified: 'Doğrulandı',
    'Verified apps': 'Doğrulanmış uygulamalar',
    'Verified {0}': '{0} tarihinde doğrulandı',
    Verify: 'Doğrula',
    'Verify a domain': 'Bir alan adı doğrulayın',
    'Verify a domain first.': 'Önce bir alan adı doğrulayın.',
    'Verify your company’s domains, manage the 2earl accounts at them, connect your directory (Okta, Microsoft Entra ID or any SCIM 2.0 client) and your single sign-on.':
      'Şirketinizin alan adlarını doğrulayın, oradaki 2earl hesaplarını yönetin, dizininizi (Okta, Microsoft Entra ID ya da herhangi bir SCIM 2.0 istemcisi) ve çoklu oturum açma hizmetinizi bağlayın.',
    'Verify your domain, manage your people’s accounts, connect your single sign-on and directory, and set security rules. {0} of 5 done.':
      'Alan adınızı doğrulayın, kişilerinizin hesaplarını yönetin, çoklu oturum açma hizmetinizi ve dizininizi bağlayın ve güvenlik kurallarını belirleyin. 5 adımdan {0} tanesi tamam.',
    Waiting: 'Bekliyor',
    'Waiting for the first events': 'İlk olaylar bekleniyor',
    'Waiting for you': 'Sizi bekliyor',
    'Waiting to join <0>{0}</0>': 'Katılmayı bekleyenler <0>{0}</0>',
    'Want a copy first? <0>Download your data</0>.':
      'Önce bir kopya mı istiyorsunuz? <0>Verilerinizi indirin</0>.',
    'Ways to sign in': 'Giriş yolları',
    'We accept 2earl’s <0>data processing terms</0> for these accounts':
      'Bu hesaplar için 2earl’ün <0>veri işleme koşullarını</0> kabul ediyoruz',
    'We couldn’t look the record up just now. Try again in a minute':
      'Kaydı şu an sorgulayamadık. Bir dakika sonra yeniden deneyin',
    'We couldn’t look the record up just now. Try again in a minute.':
      'Kaydı şu an sorgulayamadık. Bir dakika sonra yeniden deneyin.',
    'We couldn’t send the email': 'E-postayı gönderemedik',
    'We remove <0>{0}</0> from your account. Everything else stays, and you sign in another way.':
      '<0>{0}</0> adresini hesabınızdan kaldırırız. Diğer her şey kalır ve başka bir yolla giriş yaparsınız.',
    'We send a code to the address to check it’s yours. After that, you can sign in with a code sent there':
      'Adresin size ait olduğunu denetlemek için oraya bir kod göndeririz. Ardından oraya gönderilen bir kodla giriş yapabilirsiniz',
    'We send a code to the address to check it’s yours. After that, you can sign in with a code sent there.':
      'Adresin size ait olduğunu denetlemek için oraya bir kod göndeririz. Ardından oraya gönderilen bir kodla giriş yapabilirsiniz.',
    'We sent a 6-digit code to <0>{0}</0>. It works for 10 minutes.':
      '<0>{0}</0> adresine 6 haneli bir kod gönderdik. 10 dakika boyunca geçerli.',
    'We sent a new code. Earlier ones no longer work':
      'Yeni bir kod gönderdik. Öncekiler artık çalışmıyor',
    'We sent a new code. Earlier ones no longer work.':
      'Yeni bir kod gönderdik. Öncekiler artık çalışmıyor.',
    Welcome: 'Hoş geldiniz',
    'We’ll send a code to <0>{0}</0>.': '<0>{0}</0> adresine bir kod göndereceğiz.',
    'We’ve sent several codes recently, so we’re pausing for a while to protect the inbox. Use the newest code you got, or try again in an hour.':
      'Son zamanlarda birkaç kod gönderdik; gelen kutusunu korumak için bir süre ara veriyoruz. Aldığınız en yeni kodu kullanın ya da bir saat sonra yeniden deneyin.',
    When: 'Ne zaman',
    'When your provider announces a new certificate, paste it here: both are accepted, so sign-in keeps working when it switches. Owners get an email 30, 7 and 1 days before the certificates expire.':
      'Sağlayıcınız yeni bir sertifika duyurduğunda onu buraya yapıştırın: ikisi de kabul edilir, böylece geçiş yapıldığında giriş çalışmaya devam eder. Sahipler sertifikaların süresi dolmadan 30, 7 ve 1 gün önce e-posta alır.',
    'Who may use it': 'Kimler kullanabilir',
    Withdraw: 'Geri al',
    'Work email address': 'İş e-posta adresi',
    'Working: last delivered {0}': 'Çalışıyor: son gönderim {0}',
    'Write (read-and-write keys)': 'Yazma (okuma ve yazma anahtarları)',
    'Wrong email code': 'Yanlış e-posta kodu',
    You: 'Siz',
    'You allowed {0} to use your 2earl account.':
      '{0} uygulamasının 2earl hesabınızı kullanmasına izin verdiniz.',
    'You become a member of “{0}”, which sees your name and address.':
      'Adınızı ve adresinizi gören “{0}” kurumunun üyesi olursunuz.',
    'You become its owner. Then invite people by email; each one joins with their own 2earl account. To have someone else own it, invite them to set it up from the admin pages instead.':
      'Kurumun sahibi siz olursunuz. Ardından kişileri e-postayla davet edin; her biri kendi 2earl hesabıyla katılır. Sahibinin başka biri olmasını istiyorsanız, onu bunun yerine yönetim sayfalarından kurumu kurmaya davet edin.',
    'You can change the name later in the organization’s settings.':
      'Adı daha sonra kurumun ayarlarından değiştirebilirsiniz.',
    'You can create a new account at any time. This is the last email you get from us about this account.':
      'İstediğiniz zaman yeni bir hesap oluşturabilirsiniz. Bu hesapla ilgili bizden aldığınız son e-posta budur.',
    'You can disconnect this app at any time in your account.':
      'Bu uygulamanın bağlantısını hesabınızdan istediğiniz zaman kesebilirsiniz.',
    'You can manage its members, or hand ownership to someone else':
      'Üyelerini yönetebilir ya da sahipliği başka birine devredebilirsiniz',
    'You can manage its members, or hand ownership to someone else.':
      'Üyelerini yönetebilir ya da sahipliği başka birine devredebilirsiniz.',
    'You can no longer sign in to 2earl with codes sent to {0}.':
      'Artık {0} adresine gönderilen kodlarla 2earl’e giriş yapamazsınız.',
    'You can no longer sign in to 2earl with sign-in with {0}.':
      'Artık {0} ile 2earl’e giriş yapamazsınız.',
    'You can no longer sign in to 2earl with the Google account {0}.':
      'Artık {0} Google hesabıyla 2earl’e giriş yapamazsınız.',
    'You can no longer sign in with codes sent to {0}.':
      'Artık {0} adresine gönderilen kodlarla giriş yapamazsınız.',
    'You can no longer sign in with sign-in with {0}.': 'Artık {0} ile giriş yapamazsınız.',
    'You can no longer sign in with the Google account {0}.':
      'Artık {0} Google hesabıyla giriş yapamazsınız.',
    'You can now sign in to 2earl with codes sent to {0}.':
      'Artık {0} adresine gönderilen kodlarla 2earl’e giriş yapabilirsiniz.',
    'You can now sign in to 2earl with the Google account {0}.':
      'Artık {0} Google hesabıyla 2earl’e giriş yapabilirsiniz.',
    'You can now sign in with Google too': 'Artık Google ile de giriş yapabilirsiniz',
    'You can now sign in with Google too.': 'Artık Google ile de giriş yapabilirsiniz.',
    'You can now sign in with a code sent to that address too':
      'Artık o adrese gönderilen bir kodla da giriş yapabilirsiniz',
    'You can now sign in with a code sent to that address too.':
      'Artık o adrese gönderilen bir kodla da giriş yapabilirsiniz.',
    'You can now sign in with codes sent to {0}.':
      'Artık {0} adresine gönderilen kodlarla giriş yapabilirsiniz.',
    'You can now sign in with the Google account {0}.':
      'Artık {0} Google hesabıyla giriş yapabilirsiniz.',
    'You can see what it may do, and disconnect it at any time.':
      'Neler yapabileceğini görebilir ve bağlantısını istediğiniz zaman kesebilirsiniz.',
    'You can sign in again as usual; apps you use need to be connected again. If you didn’t expect this, ask the organization’s admins.':
      'Her zamanki gibi yeniden giriş yapabilirsiniz; kullandığınız uygulamaların yeniden bağlanması gerekir. Bunu beklemiyorduysanız kurumun yöneticilerine sorun.',
    'You can’t change your own account here.': 'Kendi hesabınızı burada değiştiremezsiniz.',
    'You can’t join it right now. The invitation still works until it expires':
      'Şu an katılamazsınız. Davet süresi dolana kadar geçerli olmaya devam eder',
    'You can’t join it right now. The invitation still works until it expires.':
      'Şu an katılamazsınız. Davet süresi dolana kadar geçerli olmaya devam eder.',
    'You can’t remove that address, leave the organization or delete the account yourself. You can still download your data.':
      'Bu adresi kaldıramaz, kurumdan ayrılamaz ya da hesabı kendiniz silemezsiniz. Verilerinizi yine de indirebilirsiniz.',
    'You chose a different Google account from the one you sign in to 2earl with. Nothing was deleted.':
      '2earl’e giriş yaptığınızdan farklı bir Google hesabı seçtiniz. Hiçbir şey silinmedi.',
    'You get this because you’re an owner of the organization.':
      'Bunu kurumun sahiplerinden biri olduğunuz için alıyorsunuz.',
    'You got this email because of your 2earl account, or because someone used this address with 2earl. 2earl never asks for a password or a code by email or phone.':
      'Bu e-postayı 2earl hesabınız nedeniyle ya da biri bu adresi 2earl’de kullandığı için aldınız. 2earl asla e-postayla veya telefonla parola ya da kod istemez.',
    'You joined the organization': 'Kuruma katıldınız',
    'You joined the organization.': 'Kuruma katıldınız.',
    'You left the organization': 'Kurumdan ayrıldınız',
    'You left the organization.': 'Kurumdan ayrıldınız.',
    'You signed up as <0>{0}</0>.': '<0>{0}</0> olarak kaydoldunuz.',
    'You stopped managing the accounts at the domain. They belong to their people again':
      'Alan adındaki hesapları yönetmeyi bıraktınız. Hesaplar yeniden sahiplerine ait',
    'You stopped managing the accounts at the domain. They belong to their people again.':
      'Alan adındaki hesapları yönetmeyi bıraktınız. Hesaplar yeniden sahiplerine ait.',
    'You were signed out everywhere': 'Her yerde oturumunuz kapatıldı',
    'You were signed out of 2earl everywhere': '2earl’de her yerde oturumunuz kapatıldı',
    'Your 2earl account ({0})': '2earl hesabınız ({0})',
    'Your 2earl account and everything in it were deleted, and every connected app was disconnected.':
      '2earl hesabınız ve içindeki her şey silindi, her bağlı uygulamanın bağlantısı kesildi.',
    'Your 2earl account is no longer staff: it can’t open the admin pages. The account itself is unchanged.':
      '2earl hesabınız artık ekipte değil: yönetim sayfalarını açamaz. Hesabın kendisi değişmedi.',
    'Your 2earl account is signed out in this browser.':
      '2earl hesabınızın bu tarayıcıdaki oturumu kapatıldı.',
    'Your 2earl account was deactivated': '2earl hesabınız devre dışı bırakıldı',
    'Your 2earl account was deleted': '2earl hesabınız silindi',
    'Your 2earl account was given the support role: you can see users and organizations and help them, but change little.':
      '2earl hesabınıza destek rolü verildi: kullanıcıları ve kurumları görebilir ve onlara yardım edebilirsiniz, ama çok az şeyi değiştirebilirsiniz.',
    'Your 2earl account was made an admin of 2earl: you can manage users, organizations and their setup invitations, and apps.':
      '2earl hesabınız 2earl yöneticisi yapıldı: kullanıcıları, kurumları ve kurulum davetlerini ve uygulamaları yönetebilirsiniz.',
    'Your 2earl account works again': '2earl hesabınız yeniden çalışıyor',
    'Your 2earl account, its link to Google and its sessions are gone, and connected apps no longer have access.':
      '2earl hesabınız, Google bağlantısı ve oturumları silindi; bağlı uygulamaların artık erişimi yok.',
    'Your 2earl staff role was removed': '2earl ekip rolünüz kaldırıldı',
    'Your account': 'Hesabınız',
    'Your account and everything it holds are deleted, here and in every 2earl service. You’ll confirm it on the next page.':
      'Hesabınız ve içindeki her şey burada ve her 2earl hizmetinde silinir. Bir sonraki sayfada onaylayacaksınız.',
    'Your account and its data are kept. If you think this is a mistake, ask the organization’s admins.':
      'Hesabınız ve verileri saklanır. Bunun bir hata olduğunu düşünüyorsanız kurumun yöneticilerine sorun.',
    'Your account and your organization': 'Hesabınız ve kurumunuz',
    'Your account can no longer open 2earl’s admin pages.':
      'Hesabınız artık 2earl’ün yönetim sayfalarını açamaz.',
    'Your account can open 2earl’s admin pages.':
      'Hesabınız 2earl’ün yönetim sayfalarını açabilir.',
    'Your account has a second factor. Use it to finish signing in.':
      'Hesabınızın ikinci bir doğrulama adımı var. Girişi tamamlamak için onu kullanın.',
    'Your account has an address at that domain. The next time you sign in, choose whether the organization manages your account, or keep it your own by removing that address from it.':
      'Hesabınızın o alan adında bir adresi var. Bir sonraki girişinizde hesabınızı kurumun yönetip yönetmeyeceğini seçin ya da o adresi hesaptan kaldırarak kendinize ait tutun.',
    'Your account is deleted': 'Hesabınız silindi',
    'Your account is deleted as soon as you confirm with Google. It can’t be restored.':
      'Hesabınız Google ile onayladığınız anda silinir. Geri getirilemez.',
    'Your account is deleted as soon as you confirm with a code we email you. It can’t be restored.':
      'Hesabınız size e-postayla gönderdiğimiz bir kodla onayladığınız anda silinir. Geri getirilemez.',
    'Your account is ready': 'Hesabınız hazır',
    'Your account needs a second factor to open the admin pages. If you didn’t expect this, tell 2earl at legal@2earl.com.':
      'Hesabınızın yönetim sayfalarını açmak için ikinci bir doğrulama adımına ihtiyacı var. Bunu beklemiyorduysanız legal@2earl.com adresinden 2earl’e bildirin.',
    'Your account signs in with <0>{0}</0>. “{1}” proved it controls that domain. Choose what happens to your account.':
      'Hesabınız <0>{0}</0> ile giriş yapıyor. “{1}” o alan adını kontrol ettiğini kanıtladı. Hesabınıza ne olacağını seçin.',
    'Your account was deactivated': 'Hesabınız devre dışı bırakıldı',
    'Your account was deleted': 'Hesabınız silindi',
    'Your account was not deleted': 'Hesabınız silinmedi',
    'Your account works again': 'Hesabınız yeniden çalışıyor',
    'Your data': 'Verileriniz',
    'Your device is signed in': 'Cihazınızda giriş yapıldı',
    'Your device stays signed out. You can close this page.':
      'Cihazınızda oturum kapalı kalır. Bu sayfayı kapatabilirsiniz.',
    'Your directory decides roles: members of a group marked admin are admins, of one marked auditor are auditors (admin wins), and everyone else it provisioned is a member. Owners never change':
      'Rollere dizininiz karar verir: yönetici olarak işaretlenmiş bir grubun üyeleri yönetici, denetçi olarak işaretlenmiş bir grubun üyeleri denetçidir (yönetici rolü önceliklidir); eklediği diğer herkes üyedir. Sahipler asla değişmez',
    'Your directory decides roles: members of a group marked admin are admins, of one marked auditor are auditors (admin wins), and everyone else it provisioned is a member. Owners never change.':
      'Rollere dizininiz karar verir: yönetici olarak işaretlenmiş bir grubun üyeleri yönetici, denetçi olarak işaretlenmiş bir grubun üyeleri denetçidir (yönetici rolü önceliklidir); eklediği diğer herkes üyedir. Sahipler asla değişmez.',
    'Your directory decides this person’s role: change their groups there.':
      'Bu kişinin rolüne dizininiz karar verir: gruplarını orada değiştirin.',
    'Your fingerprint, face, screen lock or a security key. Passkeys only work on login.2earl.com, so they can’t be phished. A passkey also signs you in on its own, in one step.':
      'Parmak iziniz, yüzünüz, ekran kilidiniz ya da bir güvenlik anahtarı. Geçiş anahtarları yalnızca login.2earl.com’da çalıştığı için oltalamayla ele geçirilemez. Bir geçiş anahtarı sizi tek başına, tek adımda da giriş yaptırır.',
    'Your identity provider will sign with a new certificate around then. Paste the new one as the next signing certificate on Domains & SSO now: 2earl accepts both, so sign-in keeps working when the provider switches.':
      'Kimlik sağlayıcınız o sıralarda yeni bir sertifikayla imzalamaya başlayacak. Yenisini şimdi Alan adları ve SSO sayfasına sonraki imzalama sertifikası olarak yapıştırın: 2earl ikisini de kabul eder, böylece sağlayıcı geçiş yaptığında giriş çalışmaya devam eder.',
    'Your invitation. While sign-up is closed, signing in again needs a new one':
      'Davetiniz. Kayıt kapalıyken yeniden giriş yapmak için yeni bir davet gerekir',
    'Your name <0>optional, shown on your account and to people you share with</0>':
      'Adınız <0>isteğe bağlı; hesabınızda ve paylaştığınız kişilere gösterilir</0>',
    'Your name and email address ({0}), and how you sign in':
      'Adınız ve e-posta adresiniz ({0}) ve nasıl giriş yaptığınız',
    'Your organization doesn’t allow this app': 'Kurumunuz bu uygulamaya izin vermiyor',
    'This app is only for its team': 'Bu uygulama yalnızca kendi ekibi içindir',
    '“{0}” can be used only by the people 2earl added to its team. Your account is not one of them.':
      '“{0}” yalnızca 2earl’ün ekibine eklediği kişilerce kullanılabilir. Hesabınız bunlardan biri değil.',
    'Only its team may use it: nobody else can sign in to it or connect an app to it':
      'Yalnızca ekibi kullanabilir: başka kimse oturum açamaz ya da uygulama bağlayamaz',
    'Team only': 'Yalnızca ekip',
    'Who may use it: <0>{0}</0>': 'Kimler kullanabilir: <0>{0}</0>',
    'Anyone with a 2earl account': '2earl hesabı olan herkes',
    'Anyone, but its staff side only its team': 'Herkes; ancak yönetim tarafı yalnızca kendi ekibi',
    'Only its team': 'Yalnızca kendi ekibi',
    'People sign up by themselves and are added to its people the first time they sign in.':
      'Kişiler kendileri kaydolur ve ilk oturum açtıklarında kişilerine eklenir.',
    'Customers sign up as above. Its back office (what its staff roles let someone do) is for the people on its team and the 2earl owner; 2earl staff roles give nothing there.':
      'Müşteriler yukarıdaki gibi kaydolur. Yönetim tarafı (personel rollerinin yaptırdıkları) ekibindeki kişiler ve 2earl sahibi içindir; 2earl personel rolleri orada hiçbir şey vermez.',
    'Nobody else can sign in to it or connect an app to it. There is no sign-up: you add people on its team’s page.':
      'Başka kimse oturum açamaz ya da uygulama bağlayamaz. Kayıt yoktur: kişileri ekibinin sayfasından eklersiniz.',
    'No team yet: only the 2earl owner gets in': 'Henüz ekip yok: yalnızca 2earl sahibi girebilir',
    'Its people': 'Kişileri',
    'Make its team': 'Ekibini oluştur',
    'Open its team': 'Ekibini aç',
    'Anyone with a 2earl account may use it. Each person is added here the first time they sign in to it or connect an app to it; nobody is added by hand.':
      '2earl hesabı olan herkes kullanabilir. Her kişi, ilk kez oturum açtığında ya da bir uygulama bağladığında buraya eklenir; kimse elle eklenmez.',
    'Anyone may use it as a customer and is added here the first time they sign in. Its staff side is only for the people on its team and the 2earl owner.':
      'Herkes müşteri olarak kullanabilir ve ilk oturum açtığında buraya eklenir. Yönetim tarafı yalnızca ekibindeki kişiler ve 2earl sahibi içindir.',
    'Only the people on its team and the 2earl owner may use it. This list shows who of them has, and when.':
      'Yalnızca ekibindeki kişiler ve 2earl sahibi kullanabilir. Bu liste, onlardan kimin ne zaman kullandığını gösterir.',
    'Who may get in': 'Kimler girebilir',
    'People on its team: {0}': 'Ekibindeki kişi sayısı: {0}',
    'They, and the 2earl owner, may use its staff side. To let someone in or take someone out, change the team.':
      'Onlar ve 2earl sahibi yönetim tarafını kullanabilir. Birini içeri almak ya da çıkarmak için ekibi değiştirin.',
    'They, and the 2earl owner, may use it. To let someone in or take someone out, change the team.':
      'Onlar ve 2earl sahibi kullanabilir. Birini içeri almak ya da çıkarmak için ekibi değiştirin.',
    'It has no team yet, so only the 2earl owner gets in.':
      'Henüz ekibi yok; bu yüzden yalnızca 2earl sahibi girebilir.',
    'People who have used it': 'Kullanmış olan kişiler',
    'Nobody has used it since this list began (5 December 2026).':
      'Bu liste başladığından (5 Aralık 2026) beri kimse kullanmadı.',
    'On its team': 'Ekibinde',
    'First used (UTC)': 'İlk kullanım (UTC)',
    'Last used (UTC)': 'Son kullanım (UTC)',
    'First used': 'İlk kullanım',
    'Last used': 'Son kullanım',
    'The {0} most recent of {1}.': '{1} kişiden en son {0} kişi.',
    'These apps are run by their own team, not by 2earl staff: a staff role gives nothing there. To let someone work in one, add them to its team.':
      'Bu uygulamaları 2earl personeli değil, kendi ekipleri yürütür: personel rolü orada hiçbir şey vermez. Birinin orada çalışması için onu uygulamanın ekibine ekleyin.',
    'That app’s roles are given in its team, to the people on it.':
      'Bu uygulamanın rolleri kendi ekibinde, ekipteki kişilere verilir.',
    'Search and read the books': 'Eserlerde arama yapma ve onları okuma',
    'Add, reprocess and remove books': 'Eser ekleme, yeniden işleme ve kaldırma',
    Reader: 'Okur',
    Librarian: 'Kütüphaneci',
    'Add and remove books in 2earl Books': '2earl Books’a eser ekleme ve eser kaldırma',
    'Your organization manages accounts at your address’s domain':
      'Kurumunuz adresinizin alan adındaki hesapları yönetiyor',
    'Your organization manages this account': 'Bu hesabı kurumunuz yönetiyor',
    'Your organizations': 'Kurumlarınız',
    'Your own invitation': 'Kendi davetiniz',
    'Your ownership of “{0}”: {1} becomes its owner':
      '“{0}” kurumundaki sahipliğiniz: {1} kurumun sahibi olur',
    'Your role can’t do that. Ask an admin.': 'Rolünüz bunu yapamaz. Bir yöneticiye sorun.',
    'Your sign-in code': 'Giriş kodunuz',
    'Your staff role was removed': 'Ekip rolünüz kaldırıldı',
    'You’re 2earl support': '2earl destek ekibindesiniz',
    'You’re a 2earl admin': '2earl yöneticisisiniz',
    'You’re in 50 organizations, the most an account can be in. Leave one first':
      '50 kurumdasınız; bir hesabın olabileceği en fazla sayı bu. Önce birinden ayrılın',
    'You’re in 50 organizations, the most an account can be in. Leave one first.':
      '50 kurumdasınız; bir hesabın olabileceği en fazla sayı bu. Önce birinden ayrılın.',
    'You’re in too many organizations': 'Çok fazla kurumdasınız',
    'You’re invited to set up an organization and manage it.':
      'Bir kurum kurmaya ve onu yönetmeye davet edildiniz.',
    'You’re not in an organization yet. Accept an invitation someone sends you. Organizations are set up by invitation from 2earl.':
      'Henüz bir kurumda değilsiniz. Size gönderilen bir daveti kabul edin. Kurumlar 2earl’ün davetiyle kurulur.',
    'You’re not in an organization yet. Create one, or invite someone to set one up from the admin pages.':
      'Henüz bir kurumda değilsiniz. Bir tane oluşturun ya da yönetim sayfalarından birini kurum kurmaya davet edin.',
    'You’re now an admin at 2earl': 'Artık 2earl’de yöneticisiniz',
    'You’re now an owner': 'Artık sahipsiniz',
    'You’re now an owner of an organization on 2earl': 'Artık 2earl’de bir kurumun sahibisiniz',
    'You’re now an owner of the organization “{0}”, because its only owner deleted their 2earl account':
      'Tek sahibi 2earl hesabını sildiği için artık “{0}” kurumunun sahibisiniz',
    'You’re now an owner of the organization “{0}”, because its only owner deleted their 2earl account.':
      'Tek sahibi 2earl hesabını sildiği için artık “{0}” kurumunun sahibisiniz.',
    'You’re now an owner of “{0}”': 'Artık “{0}” kurumunun sahibisiniz',
    'You’re now an owner of “{0}”.': 'Artık “{0}” kurumunun sahibisiniz.',
    'You’re now support at 2earl': 'Artık 2earl destek ekibindesiniz',
    'You’re signed in as {0}, which doesn’t sign in with {1}. Sign in with the account that uses that address, or add the address to this account first.':
      '{0} olarak giriş yaptınız; bu hesap {1} ile giriş yapmıyor. O adresi kullanan hesapla giriş yapın ya da önce adresi bu hesaba ekleyin.',
    'You’re signed out': 'Çıkış yaptınız',
    'You’re the only owner. Make someone else an owner first, or delete the organization.':
      'Tek sahip sizsiniz. Önce başka birini sahip yapın ya da kurumu silin.',
    'You’re the only owner. To leave, make someone else an owner first, or delete the organization.':
      'Tek sahip sizsiniz. Ayrılmak için önce başka birini sahip yapın ya da kurumu silin.',
    Services: 'Servisler',
    'Service registered': 'Servis kaydedildi',
    'Service updated': 'Servis güncellendi',
    'Service deleted': 'Servis silindi',
    'This organization is not enabled for that app.': 'Bu kurumda o uygulama etkin değil.',
    'No apps with API access are enabled for this organization yet. Once an app is enabled for your organization, you can create service accounts for it here.':
      'Bu kurumda henüz API erişimine sahip etkin bir uygulama yok. Kurumunuz için bir uygulama etkinleştirildiğinde burada servis hesapları oluşturabilirsiniz.',
    'You’ve sent {0} invitations today, the most for one day. Try again tomorrow.':
      'Bugün {0} davet gönderdiniz; bir gün için en fazla bu kadar. Yarın yeniden deneyin.',
    'a code by email': 'e-postayla kod',
    'a passkey': 'bir geçiş anahtarıyla',
    'added a group': 'bir grup ekledi',
    'added a second factor': 'ikinci doğrulama adımı ekledi',
    'added a way to sign in': 'bir giriş yolu ekledi',
    'added someone': 'birini ekledi',
    'added the domain {0}': '{0} alan adını ekledi',
    'added {0}': '{0} kişisini ekledi',
    admin: 'yönetici',
    'allowed an app': 'bir uygulamaya izin verdi',
    'allowed any app again': 'yeniden her uygulamaya izin verdi',
    'allowed only chosen apps for managed accounts':
      'yönetilen hesaplar için yalnızca seçilen uygulamalara izin verdi',
    'an email code': 'bir e-posta koduyla',
    'as {0} on {1}': '{1} tarihinde {0} olarak',
    auditor: 'denetçi',
    'authenticator app': 'doğrulama uygulaması',
    'became an owner, after the only owner deleted their account':
      'tek sahip hesabını sildikten sonra sahip oldu',
    'by {0}': 'davet eden: {0}',
    'changed a group': 'bir grubu değiştirdi',
    'changed the OpenID Connect single sign-on settings (who can sign in as your people)':
      'OpenID Connect çoklu oturum açma ayarlarını değiştirdi (kimlerin sizin kişileriniz olarak giriş yapabileceğini)',
    'changed the SAML single sign-on settings (who can sign in as your people)':
      'SAML çoklu oturum açma ayarlarını değiştirdi (kimlerin sizin kişileriniz olarak giriş yapabileceğini)',
    'changed the audit stream': 'denetim akışını değiştirdi',
    'changed the security rules for managed accounts':
      'yönetilen hesapların güvenlik kurallarını değiştirdi',
    'changed where the activity log is streamed':
      'etkinlik kaydının nereye aktarıldığını değiştirdi',
    'confirmed a second factor': 'ikinci doğrulama adımını onayladı',
    'connected an app': 'bir uygulama bağladı',
    'created a directory sync (SCIM) token': 'bir dizin eşitleme (SCIM) token’ı oluşturdu',
    'created a directory sync token': 'bir dizin eşitleme token’ı oluşturdu',
    'created a managed account for someone': 'biri için yönetilen bir hesap oluşturdu',
    'created a managed account for {0}': '{0} için yönetilen bir hesap oluşturdu',
    'created the API key “{0}” (read and write)': '“{0}” API anahtarını oluşturdu (okuma ve yazma)',
    'created the API key “{0}” (read)': '“{0}” API anahtarını oluşturdu (okuma)',
    'created the organization': 'kurumu oluşturdu',
    'created {0}': '{0} tarihinde oluşturuldu',
    'deactivated an account': 'bir hesabı devre dışı bıraktı',
    'deactivated {0}': '{0} hesabını devre dışı bıraktı',
    'declined an invitation': 'bir daveti reddetti',
    'deleted a managed account': 'yönetilen bir hesabı sildi',
    'deleted a managed account, 30 days after the directory removed it':
      'dizin kaldırdıktan 30 gün sonra yönetilen bir hesabı sildi',
    'deleted account': 'silinmiş hesap',
    'deprovisioned a person': 'bir kişiyi kaldırdı',
    'disconnected an app': 'bir uygulamanın bağlantısını kesti',
    'downloaded the audit log': 'denetim kaydını indirdi',
    'downloaded their data': 'verilerini indirdi',
    'downloaded {0} days of the audit log': 'denetim kaydının {0} günlük kısmını indirdi',
    'e.g. Checked with the publisher on …': 'ör. Yayıncıyla … tarihinde kontrol edildi',
    'e.g. MacBook, YubiKey': 'ör. MacBook, YubiKey',
    'e.g. Prompt Share backup server': 'ör. Prompt Share yedek sunucusu',
    'email code': 'e-posta kodu',
    'ended a session': 'bir oturumu sonlandırdı',
    'entered a wrong second-factor code': 'yanlış bir ikinci adım kodu girdi',
    'failed to sign in': 'giriş yapamadı',
    'from {0}': 'kaynak: {0}',
    'got a managed account': 'yönetilen bir hesap aldı',
    'invited someone as {0}': 'birini {0} olarak davet etti',
    'invited {0}': '{0} tarihinde davet edildi',
    'invited {0} by {1}': '{0} tarihinde {1} tarafından davet edildi',
    'joined as {0}': '{0} olarak katıldı',
    'joined {0}': '{0} tarihinde katıldı',
    'kept their account personal': 'hesabını kişisel tuttu',
    'last sign-in {0}': 'son giriş {0}',
    'last used {0}': 'son kullanım {0}',
    'left the organization': 'kurumdan ayrıldı',
    'lost access to an app': 'bir uygulamaya erişimini kaybetti',
    'lost access to an app that isn’t allowed': 'izin verilmeyen bir uygulamaya erişimini kaybetti',
    'made the members of “{0}” admins': '“{0}” grubunun üyelerini yönetici yaptı',
    'made the members of “{0}” auditors': '“{0}” grubunun üyelerini denetçi yaptı',
    'made their account a managed account': 'hesabını yönetilen hesap yaptı',
    'made {0} a member': '{0} kişisini üye yaptı',
    'made {0} admin': '{0} kişisini yönetici yaptı',
    'made {0} an admin': '{0} kişisini yönetici yaptı',
    'made {0} an auditor': '{0} kişisini denetçi yaptı',
    'made {0} auditor': '{0} kişisini denetçi yaptı',
    'made {0} member': '{0} kişisini üye yaptı',
    'made {0} owner': '{0} kişisini sahip yaptı',
    'made {0} {1}': '{0} kişisini {1} yaptı',
    'managed by {0}': '{0} tarafından yönetiliyor',
    member: 'üye',
    'never signed in': 'hiç giriş yapmadı',
    'never used': 'hiç kullanılmadı',
    'no domains': 'alan adı yok',
    'no second factor': 'ikinci doğrulama adımı yok',
    none: 'yok',
    or: 'ya da',
    owner: 'sahip',
    'owners: {0}': 'sahipler: {0}',
    'provisioned a person': 'bir kişi ekledi',
    'reactivated an account': 'bir hesabı yeniden etkinleştirdi',
    'reactivated the organization': 'kurumu yeniden etkinleştirdi',
    'reactivated {0}': '{0} hesabını yeniden etkinleştirdi',
    'removed a former member': 'eski bir üyeyi çıkardı',
    'removed a group': 'bir grubu kaldırdı',
    'removed a second factor': 'bir doğrulama adımını kaldırdı',
    'removed a way to sign in': 'bir giriş yolunu kaldırdı',
    'removed an account: deactivated, deleted in 30 days':
      'bir hesabı kaldırdı: devre dışı bırakıldı, 30 gün içinde silinecek',
    'removed an allowed app': 'izin verilen bir uygulamayı kaldırdı',
    'removed someone': 'birini çıkardı',
    'removed the audit stream': 'denetim akışını kaldırdı',
    'removed the domain {0}': '{0} alan adını kaldırdı',
    'removed {0}': '{0} kişisini çıkardı',
    'removed {0}: deactivated, deleted in 30 days':
      '{0} hesabını kaldırdı: devre dışı bırakıldı, 30 gün içinde silinecek',
    'renamed the organization': 'kurumun adını değiştirdi',
    'required single sign-on for managed accounts':
      'yönetilen hesaplar için çoklu oturum açmayı zorunlu tuttu',
    'revoked a directory sync token': 'bir dizin eşitleme token’ını iptal etti',
    'revoked an API key': 'bir API anahtarını iptal etti',
    'saved OpenID Connect single sign-on, off':
      'OpenID Connect çoklu oturum açmayı kaydetti, kapalı',
    'saved OpenID Connect single sign-on, on': 'OpenID Connect çoklu oturum açmayı kaydetti, açık',
    'saved, turned off, single sign-on': 'çoklu oturum açmayı kaydetti ve kapattı',
    'second factor: {0}': 'ikinci doğrulama adımı: {0}',
    'security rules set': 'güvenlik kuralları belirlendi',
    'sent again {0}': '{0} yeniden gönderildi',
    'set up the organization from 2earl’s invitation': 'kurumu 2earl’ün davetiyle kurdu',
    'signed an account out everywhere': 'bir hesabın her yerdeki oturumunu kapattı',
    'signed in': 'giriş yaptı',
    'signed in with a passkey': 'geçiş anahtarıyla giriş yaptı',
    'signed in with an email code': 'e-posta koduyla giriş yaptı',
    'signed in with single sign-on': 'çoklu oturum açmayla giriş yaptı',
    'signed in with {0}': '{0} ile giriş yaptı',
    'signed out': 'çıkış yaptı',
    'signed {0} out everywhere': '{0} hesabının her yerdeki oturumunu kapattı',
    'signs in with Google and email code': 'Google ve e-posta koduyla giriş yapıyor',
    'signs in with email code': 'e-posta koduyla giriş yapıyor',
    'signs in with {0}': '{0} ile giriş yapıyor',
    'single sign-on': 'çoklu oturum açmayla',
    'some managed accounts became personal again': 'bazı yönetilen hesaplar yeniden kişisel oldu',
    'staff opened the organization to help (members, domains, activity)':
      'ekibi yardım için kurumu açtı (üyeler, alan adları, etkinlik)',
    'started managing the accounts at {0}': '{0} adresindeki hesapları yönetmeye başladı',
    'stopped giving the members of “{0}” a role': '“{0}” grubunun üyelerine rol vermeyi bıraktı',
    'stopped managing the accounts at {0}': '{0} adresindeki hesapları yönetmeyi bıraktı',
    'stopped requiring single sign-on for managed accounts':
      'yönetilen hesaplar için çoklu oturum açmayı zorunlu tutmayı bıraktı',
    'stopped streaming the activity log': 'etkinlik kaydını aktarmayı durdurdu',
    'suggested name “{0}”': 'önerilen ad “{0}”',
    'suspended the organization': 'kurumu askıya aldı',
    'told the owners that single sign-on’s certificate expires in {0} day':
      'sahiplere çoklu oturum açma sertifikasının süresinin {0} gün içinde dolacağını bildirdi',
    'told the owners that single sign-on’s certificate expires in {0} days':
      'sahiplere çoklu oturum açma sertifikasının süresinin {0} gün içinde dolacağını bildirdi',
    'told the owners that single sign-on’s certificate has expired':
      'sahiplere çoklu oturum açma sertifikasının süresinin dolduğunu bildirdi',
    'told the owners that single sign-on’s client secret expires in {0} day':
      'sahiplere çoklu oturum açma istemci sırrının süresinin {0} gün içinde dolacağını bildirdi',
    'told the owners that single sign-on’s client secret expires in {0} days':
      'sahiplere çoklu oturum açma istemci sırrının süresinin {0} gün içinde dolacağını bildirdi',
    'told the owners that single sign-on’s client secret has expired':
      'sahiplere çoklu oturum açma istemci sırrının süresinin dolduğunu bildirdi',
    'took new SAML signing certificates from your identity provider’s metadata URL':
      'kimlik sağlayıcınızın meta veri adresinden yeni SAML imzalama sertifikaları aldı',
    'took new signing certificates from the identity provider’s metadata':
      'kimlik sağlayıcının meta verisinden yeni imzalama sertifikaları aldı',
    'turned OpenID Connect single sign-on off': 'OpenID Connect çoklu oturum açmayı kapattı',
    'turned SAML single sign-on off': 'SAML çoklu oturum açmayı kapattı',
    'turned on single sign-on': 'çoklu oturum açmayı açtı',
    'until {0}': '{0} tarihine kadar',
    'updated a person': 'bir kişiyi güncelledi',
    'used a recovery code': 'bir kurtarma kodu kullandı',
    'verified the domain {0}': '{0} alan adını doğruladı',
    'was locked out after wrong second-factor codes':
      'yanlış ikinci adım kodlarından sonra kilitlendi',
    'was refused or declined an app': 'bir uygulama reddedildi ya da uygulamayı reddetti',
    'was refused sign-in': 'girişi reddedildi',
    'was refused sign-in ({0})': 'girişi reddedildi ({0})',
    'withdrew an invitation': 'bir daveti geri aldı',
    '{0} ({1}) changed the OpenID Connect single sign-on settings (who can sign in as your people) in “{2}”.':
      '{0} ({1}), “{2}” kurumunda OpenID Connect çoklu oturum açma ayarlarını (kimlerin sizin kişileriniz olarak giriş yapabileceğini) değiştirdi.',
    '{0} ({1}) changed the OpenID Connect single sign-on settings (who can sign in as your people).':
      '{0} ({1}), OpenID Connect çoklu oturum açma ayarlarını (kimlerin sizin kişileriniz olarak giriş yapabileceğini) değiştirdi.',
    '{0} ({1}) changed the SAML single sign-on settings (who can sign in as your people) in “{2}”.':
      '{0} ({1}), “{2}” kurumunda SAML çoklu oturum açma ayarlarını (kimlerin sizin kişileriniz olarak giriş yapabileceğini) değiştirdi.',
    '{0} ({1}) changed the SAML single sign-on settings (who can sign in as your people).':
      '{0} ({1}), SAML çoklu oturum açma ayarlarını (kimlerin sizin kişileriniz olarak giriş yapabileceğini) değiştirdi.',
    '{0} ({1}) changed the security rules for managed accounts in “{2}”.':
      '{0} ({1}), “{2}” kurumunda yönetilen hesapların güvenlik kurallarını değiştirdi.',
    '{0} ({1}) changed the security rules for managed accounts.':
      '{0} ({1}), yönetilen hesapların güvenlik kurallarını değiştirdi.',
    '{0} ({1}) changed where the activity log is streamed in “{2}”.':
      '{0} ({1}), “{2}” kurumunda etkinlik kaydının nereye aktarıldığını değiştirdi.',
    '{0} ({1}) changed where the activity log is streamed.':
      '{0} ({1}), etkinlik kaydının nereye aktarıldığını değiştirdi.',
    '{0} ({1}) changed {2} ({3}) from {4} to {5} in “{6}”.':
      '{0} ({1}), “{6}” kurumunda {2} ({3}) kişisinin rolünü {4} rolünden {5} rolüne değiştirdi.',
    '{0} ({1}) changed {2} ({3}) from {4} to {5}.':
      '{0} ({1}), {2} ({3}) kişisinin rolünü {4} rolünden {5} rolüne değiştirdi.',
    '{0} ({1}) created a directory sync (SCIM) token in “{2}”.':
      '{0} ({1}), “{2}” kurumunda bir dizin eşitleme (SCIM) token’ı oluşturdu.',
    '{0} ({1}) created a directory sync (SCIM) token.':
      '{0} ({1}), bir dizin eşitleme (SCIM) token’ı oluşturdu.',
    '{0} ({1}) created an API key “{2}” with read access in “{3}”.':
      '{0} ({1}), “{3}” kurumunda okuma erişimli “{2}” API anahtarını oluşturdu.',
    '{0} ({1}) created an API key “{2}” with read access.':
      '{0} ({1}), okuma erişimli “{2}” API anahtarını oluşturdu.',
    '{0} ({1}) created an API key “{2}” with read and write access in “{3}”.':
      '{0} ({1}), “{3}” kurumunda okuma ve yazma erişimli “{2}” API anahtarını oluşturdu.',
    '{0} ({1}) created an API key “{2}” with read and write access.':
      '{0} ({1}), okuma ve yazma erişimli “{2}” API anahtarını oluşturdu.',
    '{0} ({1}) invited you to join as a member.': '{0} ({1}) sizi üye olarak katılmaya davet etti.',
    '{0} ({1}) invited you to join as an admin.':
      '{0} ({1}) sizi yönetici olarak katılmaya davet etti.',
    '{0} ({1}) invited you to join as an auditor (read-only).':
      '{0} ({1}) sizi denetçi (salt okunur) olarak katılmaya davet etti.',
    '{0} ({1}) invited you to join the organization “{2}” on 2earl, as a member.':
      '{0} ({1}) sizi 2earl’deki “{2}” kurumuna üye olarak katılmaya davet etti.',
    '{0} ({1}) invited you to join the organization “{2}” on 2earl, as an admin.':
      '{0} ({1}) sizi 2earl’deki “{2}” kurumuna yönetici olarak katılmaya davet etti.',
    '{0} ({1}) invited you to join the organization “{2}” on 2earl, as an auditor (read-only).':
      '{0} ({1}) sizi 2earl’deki “{2}” kurumuna denetçi (salt okunur) olarak katılmaya davet etti.',
    '{0} ({1}) invited {2} to join this organization as a member. Members can see who else is in the organization.':
      '{0} ({1}), {2} adresini bu kuruma üye olarak katılmaya davet etti. Üyeler kurumda başka kimlerin olduğunu görebilir.',
    '{0} ({1}) invited {2} to join this organization as an admin. Admins can invite people, remove members and admins, and change their roles.':
      '{0} ({1}), {2} adresini bu kuruma yönetici olarak katılmaya davet etti. Yöneticiler kişileri davet edebilir, üyeleri ve yöneticileri çıkarabilir ve rollerini değiştirebilir.',
    '{0} ({1}) invited {2} to join this organization as an auditor. Auditors see the members and the activity, and can download it, but can’t change anything.':
      '{0} ({1}), {2} adresini bu kuruma denetçi olarak katılmaya davet etti. Denetçiler üyeleri ve etkinliği görür ve indirebilir, ama hiçbir şeyi değiştiremez.',
    '{0} ({1}) made the directory group “{2}” admins in “{3}”.':
      '{0} ({1}), “{3}” kurumunda “{2}” dizin grubunu yönetici yaptı.',
    '{0} ({1}) made the directory group “{2}” admins.':
      '{0} ({1}), “{2}” dizin grubunu yönetici yaptı.',
    '{0} ({1}) made the directory group “{2}” auditors in “{3}”.':
      '{0} ({1}), “{3}” kurumunda “{2}” dizin grubunu denetçi yaptı.',
    '{0} ({1}) made the directory group “{2}” auditors.':
      '{0} ({1}), “{2}” dizin grubunu denetçi yaptı.',
    '{0} ({1}) made {2} ({3}) an admin in “{4}”.':
      '{0} ({1}), “{4}” kurumunda {2} ({3}) kişisini yönetici yaptı.',
    '{0} ({1}) made {2} ({3}) an admin.': '{0} ({1}), {2} ({3}) kişisini yönetici yaptı.',
    '{0} ({1}) made {2} ({3}) an auditor (reads the activity) in “{4}”.':
      '{0} ({1}), “{4}” kurumunda {2} ({3}) kişisini denetçi (etkinliği okur) yaptı.',
    '{0} ({1}) made {2} ({3}) an auditor (reads the activity).':
      '{0} ({1}), {2} ({3}) kişisini denetçi (etkinliği okur) yaptı.',
    '{0} ({1}) made {2} ({3}) an owner in “{4}”.':
      '{0} ({1}), “{4}” kurumunda {2} ({3}) kişisini sahip yaptı.',
    '{0} ({1}) made {2} ({3}) an owner.': '{0} ({1}), {2} ({3}) kişisini sahip yaptı.',
    '{0} ({1}) stopped managing accounts at {2} in “{3}”.':
      '{0} ({1}), “{3}” kurumunda {2} adresindeki hesapları yönetmeyi bıraktı.',
    '{0} ({1}) stopped managing accounts at {2}.':
      '{0} ({1}), {2} adresindeki hesapları yönetmeyi bıraktı.',
    '{0} ({1}) stopped streaming the activity log in “{2}”.':
      '{0} ({1}), “{2}” kurumunda etkinlik kaydını aktarmayı durdurdu.',
    '{0} ({1}) stopped streaming the activity log.':
      '{0} ({1}), etkinlik kaydını aktarmayı durdurdu.',
    '{0} ({1}) turned OpenID Connect single sign-on off in “{2}”.':
      '{0} ({1}), “{2}” kurumunda OpenID Connect çoklu oturum açmayı kapattı.',
    '{0} ({1}) turned OpenID Connect single sign-on off.':
      '{0} ({1}), OpenID Connect çoklu oturum açmayı kapattı.',
    '{0} ({1}) turned SAML single sign-on off in “{2}”.':
      '{0} ({1}), “{2}” kurumunda SAML çoklu oturum açmayı kapattı.',
    '{0} ({1}) turned SAML single sign-on off.': '{0} ({1}), SAML çoklu oturum açmayı kapattı.',
    '{0} ({1}) {2} in “{3}”': '{0} ({1}), “{3}” kurumunda: {2}',
    '{0} ({1}) {2} in “{3}”.': '{0} ({1}), “{3}” kurumunda: {2}.',
    '{0} account found. Suspending signs the user out everywhere and disconnects their apps; reactivating lets them sign in again.':
      '{0} hesap bulundu. Askıya almak kullanıcının her yerdeki oturumunu kapatır ve uygulamalarının bağlantısını keser; yeniden etkinleştirmek tekrar giriş yapmasını sağlar.',
    '{0} account. Signing someone out everywhere ends every session and disconnects their apps; they can sign in again at once. Ask an admin to suspend or delete an account.':
      '{0} hesap. Birinin her yerdeki oturumunu kapatmak tüm oturumlarını sonlandırır ve uygulamalarının bağlantısını keser; hemen yeniden giriş yapabilir. Bir hesabı askıya almak veya silmek için bir yöneticiye başvurun.',
    '{0} account. Suspending signs the user out everywhere and disconnects their apps; reactivating lets them sign in again.':
      '{0} hesap. Askıya almak kullanıcının her yerdeki oturumunu kapatır ve uygulamalarının bağlantısını keser; yeniden etkinleştirmek tekrar giriş yapmasını sağlar.',
    '{0} accounts found. Suspending signs the user out everywhere and disconnects their apps; reactivating lets them sign in again.':
      '{0} hesap bulundu. Askıya almak kullanıcının her yerdeki oturumunu kapatır ve uygulamalarının bağlantısını keser; yeniden etkinleştirmek tekrar giriş yapmasını sağlar.',
    '{0} accounts. Signing someone out everywhere ends every session and disconnects their apps; they can sign in again at once. Ask an admin to suspend or delete an account.':
      '{0} hesap. Birinin her yerdeki oturumunu kapatmak tüm oturumlarını sonlandırır ve uygulamalarının bağlantısını keser; hemen yeniden giriş yapabilir. Bir hesabı askıya almak veya silmek için bir yöneticiye başvurun.',
    '{0} accounts. Suspending signs the user out everywhere and disconnects their apps; reactivating lets them sign in again.':
      '{0} hesap. Askıya almak kullanıcının her yerdeki oturumunu kapatır ve uygulamalarının bağlantısını keser; yeniden etkinleştirmek tekrar giriş yapmasını sağlar.',
    '{0} active · {1} without a 2earl account yet · {2} deactivated':
      '{0} etkin · {1} henüz 2earl hesabı olmayan · {2} devre dışı',
    '{0} can now act for you': '{0} artık sizin adınıza işlem yapabilir',
    '{0} confirms deleting your 2earl account': '{0}: 2earl hesabınızı silmeyi onaylama kodu',
    '{0} days': '{0} gün',
    '{0} deactivated the account it manages.': '{0}, yönettiği hesabı devre dışı bıraktı.',
    '{0} hours': '{0} saat',
    '{0} is your 2earl code': '2earl kodunuz: {0}',
    '{0} managed accounts became personal again': '{0} yönetilen hesap yeniden kişisel oldu',
    '{0} managed · {1} deactivated': '{0} yönetilen · {1} devre dışı',
    '{0} manages this account and allows it only from its own networks. Connect to one of them (for example your company’s VPN), then sign in again.':
      '{0} bu hesabı yönetiyor ve yalnızca kendi ağlarından kullanılmasına izin veriyor. Bunlardan birine bağlanın (örneğin şirketinizin VPN’i), ardından yeniden giriş yapın.',
    '{0} manages this account and asks you to sign in through its single sign-on. Choose “Sign in with your organization (SSO)” and enter your work address.':
      '{0} bu hesabı yönetiyor ve çoklu oturum açma hizmeti üzerinden giriş yapmanızı istiyor. “Kurumunuzla giriş yapın (SSO)” seçeneğini seçin ve iş adresinizi girin.',
    '{0} manages this account and doesn’t allow signing in this way. Use one it allows ({1}), or its single sign-on.':
      '{0} bu hesabı yönetiyor ve bu şekilde giriş yapılmasına izin vermiyor. İzin verdiği bir yolu ({1}) ya da çoklu oturum açma hizmetini kullanın.',
    '{0} member': '{0} üye',
    '{0} members': '{0} üye',
    '{0} now manages 2earl accounts at {1}':
      '{0} artık {1} adresindeki 2earl hesaplarını yönetiyor',
    '{0} of 10 unused. Use one if you can’t use your passkey or app. Creating new codes replaces the old ones.':
      '10 koddan {0} tanesi kullanılmadı. Geçiş anahtarınızı veya uygulamanızı kullanamazsanız birini kullanın. Yeni kodlar oluşturmak eskilerin yerini alır.',
    '{0} open invitations': '{0} açık davet',
    '{0} organizations. Open one to see its members and setup. Suspending one freezes it: members can only leave, and 2earl services stop seeing it.':
      '{0} kurum. Üyelerini ve kurulumunu görmek için birini açın. Askıya almak kurumu dondurur: üyeler yalnızca ayrılabilir ve 2earl hizmetleri onu artık görmez.',
    '{0} passkey': '{0} geçiş anahtarı',
    '{0} passkeys': '{0} geçiş anahtarı',
    '{0} reactivated your account.': '{0} hesabınızı yeniden etkinleştirdi.',
    '{0} signed you out and asks to sign you out of your 2earl account in this browser too.':
      '{0} oturumunuzu kapattı ve bu tarayıcıda 2earl hesabınızdan da çıkış yapmanızı istiyor.',
    '{0} signed you out on every device.': '{0} tüm cihazlarınızdaki oturumlarınızı kapattı.',
    '{0}. Only owners can rename it.': '{0}. Adını yalnızca sahipler değiştirebilir.',
    '{0}: activity': '{0}: etkinlik',
    '{0}: settings': '{0}: ayarlar',
    '{0}: single sign-on’s certificate expires on {1}':
      '{0}: çoklu oturum açma sertifikasının süresi {1} tarihinde doluyor',
    '{0}: single sign-on’s certificate has expired':
      '{0}: çoklu oturum açma sertifikasının süresi doldu',
    '{0}: single sign-on’s client secret expires on {1}':
      '{0}: çoklu oturum açma istemci sırrının süresi {1} tarihinde doluyor',
    '{0}: single sign-on’s client secret has expired':
      '{0}: çoklu oturum açma istemci sırrının süresi doldu',
    '· from {0}': '· kaynak: {0}',
    '“{0}” manages accounts at your address’s domain':
      '“{0}” adresinizin alan adındaki hesapları yönetiyor',
    '“{0}” manages this account and requires a passkey. Add one to continue.':
      '“{0}” bu hesabı yönetiyor ve geçiş anahtarını zorunlu tutuyor. Devam etmek için bir tane ekleyin.',
    '“{0}” manages this account and requires a second factor. Add one to continue.':
      '“{0}” bu hesabı yönetiyor ve ikinci bir doğrulama adımını zorunlu tutuyor. Devam etmek için bir tane ekleyin.',
    '“{0}” manages this account, so only it can delete it. Ask its admins. You can still download your data.':
      '“{0}” bu hesabı yönettiği için onu yalnızca o silebilir. Yöneticilerine sorun. Verilerinizi yine de indirebilirsiniz.',
    '“{0}” manages your 2earl account and deactivated it. You can’t sign in, and connected apps lost access.':
      '“{0}” 2earl hesabınızı yönetiyor ve onu devre dışı bıraktı. Giriş yapamazsınız ve bağlı uygulamalar erişimini kaybetti.',
    '“{0}” manages your 2earl account and signed it out on every device. Connected apps lost access too.':
      '“{0}” 2earl hesabınızı yönetiyor ve tüm cihazlardaki oturumlarını kapattı. Bağlı uygulamalar da erişimini kaybetti.',
    '“{0}” manages your account and allows only some apps. Ask its admins to allow this one.':
      '“{0}” hesabınızı yönetiyor ve yalnızca bazı uygulamalara izin veriyor. Yöneticilerinden buna izin vermelerini isteyin.',
    '“{0}” reactivated the 2earl account it manages. You can sign in again.':
      '“{0}” yönettiği 2earl hesabını yeniden etkinleştirdi. Yeniden giriş yapabilirsiniz.',
    '“{0}” requires a passkey. Add another one before removing this one.':
      '“{0}” geçiş anahtarını zorunlu tutuyor. Bunu kaldırmadan önce bir tane daha ekleyin.',
    '“{0}” requires a passkey. Use your passkey, or a recovery code.':
      '“{0}” geçiş anahtarını zorunlu tutuyor. Geçiş anahtarınızı ya da bir kurtarma kodunu kullanın.',
    '“{0}” requires a second factor. Add another one before removing this one.':
      '“{0}” ikinci doğrulama adımını zorunlu tutuyor. Bunu kaldırmadan önce bir tane daha ekleyin.',
    // Permissions and roles (DESIGN §4.32).
    'See the organization’s members': 'Kurumun üyelerini görme',
    'See and download the organization’s activity': 'Kurumun etkinliğini görme ve indirme',
    'Invite people and withdraw invitations': 'Kişileri davet etme ve davetleri geri çekme',
    'Change roles of members, auditors and admins, and remove them':
      'Üyelerin, denetçilerin ve yöneticilerin rollerini değiştirme ve onları çıkarma',
    'Make, unmake and remove owners': 'Sahip yapma, sahipliği kaldırma ve sahipleri çıkarma',
    'Rename and delete the organization': 'Kurumu yeniden adlandırma ve silme',
    'Open the admin area: people, organizations, the security log':
      'Yönetim alanını açma: kişiler, kurumlar, güvenlik kaydı',
    'Sign a person out everywhere': 'Bir kişinin her yerdeki oturumunu kapatma',
    'Send an organization setup invitation again': 'Kurum kurulum davetini yeniden gönderme',
    'Suspend, reactivate, reset a second factor and delete people':
      'Kişileri askıya alma, yeniden etkinleştirme, ikinci doğrulama adımını sıfırlama ve silme',
    'Open and close sign-up, and invite people to sign up':
      'Kaydı açma ve kapatma, kişileri kayda davet etme',
    'Create organizations and invite people to set them up':
      'Kurum oluşturma ve kişileri kurum kurmaya davet etme',
    'Suspend, reactivate and delete organizations':
      'Kurumları askıya alma, yeniden etkinleştirme ve silme',
    'Manage registered apps and resource servers':
      'Kayıtlı uygulamaları ve kaynak sunucularını yönetme',
    'Give, change and take staff roles, and act on other staff':
      'Personel rollerini verme, değiştirme ve geri alma, diğer personel üzerinde işlem yapma',
    'See the organization’s cases': 'Kurumun dosyalarını görme',
    'Add, change, confirm and withdraw cases, and upload files of cases':
      'Dosya ekleme, değiştirme, onaylama ve geri çekme, dosya listesi yükleme',
    'Manage API keys and webhooks, which act for the organization':
      'Kurum adına çalışan API anahtarlarını ve webhook’ları yönetme',
    'Open Emanet Merkez and settle identity reviews':
      'Emanet Merkez’i açma ve kimlik incelemelerini sonuçlandırma',
    'Onboard partners and change their terms, prices and fields':
      'İş ortaklarını kaydetme; koşullarını, fiyatlarını ve alanlarını değiştirme',
    'Activate, suspend and vet field agents, and change their bank account for payouts':
      'Saha görevlilerini etkinleştirme, askıya alma ve inceleme; ödeme için banka hesaplarını değiştirme',
    'Confirm or dismiss deliveries to the impound lot':
      'Yediemine teslimleri onaylama ya da reddetme',
    'Issue invoices, record receipts, send payouts and close months':
      'Fatura kesme, tahsilat kaydetme, ödeme gönderme ve ay kapatma',
    'Change Emanet’s settings, providers and launch readiness':
      'Emanet’in ayarlarını, sağlayıcılarını ve yayına hazırlığını değiştirme',
    'Answer privacy requests, erase data, place legal holds and open the sealed archive':
      'Gizlilik taleplerini yanıtlama, verileri silme, yasal saklama koyma ve mühürlü arşivi açma',
    'Merkez finance': 'Merkez finans',
    'See the organization’s identity verifications and their status':
      'Kurumun kimlik doğrulamalarını ve durumlarını görme',
    'Start identity verifications for the organization': 'Kurum için kimlik doğrulaması başlatma',
    'See the identity details of people the organization verified':
      'Kurumun doğruladığı kişilerin kimlik bilgilerini görme',
    'See the photos taken during the organization’s verifications':
      'Kurumun doğrulamalarında çekilen fotoğrafları görme',
    'Approve or reject verifications that wait for the organization’s review':
      'Kurumun incelemesini bekleyen doğrulamaları onaylama ya da reddetme',
    'Change the organization’s KYC workflows and webhooks':
      'Kurumun KYC iş akışlarını ve webhook’larını değiştirme',
    'See the organization’s KYC usage, plan and statements':
      'Kurumun KYC kullanımını, planını ve hesap dökümlerini görme',
    'Delete verification data the organization holds in 2earl KYC':
      'Kurumun 2earl KYC’de tuttuğu doğrulama verilerini silme',
    'Open 2earl KYC’s back office': '2earl KYC arka ofisini açma',
    'Change 2earl KYC’s operator settings and document catalogue':
      '2earl KYC’nin işletmeci ayarlarını ve belge kataloğunu değiştirme',
    'Look up 2earl accounts by address in 2earl KYC':
      '2earl KYC’de 2earl hesaplarını adrese göre arama',
    'See KYC customers, their members and delivery logs':
      'KYC müşterilerini, üyelerini ve gönderim kayıtlarını görme',
    'Create, activate and suspend KYC customers and connect their apps':
      'KYC müşterisi oluşturma, etkinleştirme, askıya alma ve uygulamalarını bağlama',
    'Change a KYC customer’s plan': 'Bir KYC müşterisinin planını değiştirme',
    'See KYC plans and prices': 'KYC planlarını ve fiyatlarını görme',
    'Create and retire KYC plans and prices': 'KYC planları ve fiyatları oluşturma ve kaldırma',
    'Prepare, finalise and export KYC statements':
      'KYC hesap dökümlerini hazırlama, kesinleştirme ve dışa aktarma',
    'Approve a KYC customer for sensitive documents':
      'Bir KYC müşterisini hassas belgeler için onaylama',
    'Read KYC’s audit log and erasure requests': 'KYC denetim kaydını ve silme taleplerini okuma',
    'Claim and decide back-office review tasks':
      'Arka ofis inceleme görevlerini üstlenme ve sonuçlandırma',
    'Decide back-office tasks for sensitive documents':
      'Hassas belgeler için arka ofis görevlerini sonuçlandırma',
    'Assign and release back-office tasks, see queue metrics, give second approval':
      'Arka ofis görevlerini atama ve bırakma, kuyruk ölçümlerini görme, ikinci onay verme',
    'KYC owner': 'KYC sahibi',
    'KYC admin': 'KYC yöneticisi',
    'KYC developer': 'KYC geliştiricisi',
    'KYC reviewer': 'KYC inceleyicisi',
    'KYC auditor': 'KYC denetçisi',
    'KYC integration': 'KYC entegrasyonu',
    'KYC operator': 'KYC işletmecisi',
    'KYC platform admin': 'KYC platform yöneticisi',
    'KYC finance': 'KYC finans',
    'KYC compliance': 'KYC uyum',
    'KYC back-office reviewer': 'KYC arka ofis inceleyicisi',
    'KYC sensitive-documents reviewer': 'KYC hassas belge inceleyicisi',
    'KYC back-office lead': 'KYC arka ofis sorumlusu',
    'KYC support': 'KYC destek',
    'View job openings': 'Açık pozisyonları görüntüleme',
    'Create, edit, publish, and close job openings':
      'Açık pozisyon oluşturma, düzenleme, yayınlama ve kapatma',
    'View candidate applications and structured feedback':
      'Aday başvurularını ve yapılandırılmış geri bildirimleri görüntüleme',
    'Move candidate pipeline stages and record feedback':
      'Aday aşamalarını güncelleme ve geri bildirim kaydetme',
    'View people directory and onboarding status':
      'Ekip rehberini ve işe alım hazırlık durumunu görüntüleme',
    'Create and update people profiles, SCIM groups, and onboarding':
      'Kişi profillerini, SCIM gruplarını ve işe alım görevlerini yönetme',
    'View leave policies, balances, and requests':
      'İzin politikalarını, bakiyeleri ve talepleri görüntüleme',
    'Submit and cancel leave requests': 'İzin talebi oluşturma ve iptal etme',
    'Approve or reject leave requests and manage policies':
      'İzin taleplerini onaylama/reddetme ve politikaları yönetme',
    'Read immutable organization audit logs': 'Değişmez kurum denetim kayıtlarını okuma',
    'Manage organization HR settings, SSO/SCIM, and data retention':
      'Kurum İK ayarlarını, SSO/SCIM ve veri saklama sürelerini yönetme',
    'Enrol and manage HR tenant organizations (platform)':
      'İK müşteri kurumlarını kaydetme ve yönetme (platform)',
    'Inspect tenant status for platform support': 'Platform desteği için kurum durumunu inceleme',
    '2earl HR': '2earl İK',
    '2earl Books': '2earl Books',
    'Search and read the books in 2earl Books':
      '2earl Books’taki eserlerde arama yapma ve onları okuma',
    'Save, change and delete your notes in 2earl Books':
      '2earl Books’taki notlarınızı kaydetme, değiştirme ve silme',
    'Sign in to 2earl Books': '2earl Books’ta oturum açma',
    Meyl: 'Meyl',
    Moderator: 'Moderatör',
    'Meyl administration': 'Meyl yönetimi',
    'Sign in to Meyl': 'Meyl’de oturum açma',
    'Sign in to Meyl administration': 'Meyl yönetimine oturum açma',
    'Handle cases, reports, appeals and people in Meyl':
      'Meyl’de vakaları, şikâyetleri, itirazları ve kişileri ele alma',
    'Change Meyl settings, read its audit log and delete a person’s data':
      'Meyl ayarlarını değiştirme, denetim kaydını okuma ve bir kişinin verilerini silme',
    'HR Organization Owner': 'İK Kurum Sahibi',
    'People and Compliance Admin': 'İnsan ve Uyum Yöneticisi',
    Recruiter: 'İşe Alım Uzmanı',
    'Hiring Manager': 'İşe Alım Yöneticisi',
    'HR Viewer': 'İK Görüntüleyici',
    '2earl HR Support': '2earl İK Destek',
    'Partner admin': 'İş ortağı yöneticisi',
    'Case manager': 'Dosya sorumlusu',
    Viewer: 'Görüntüleyen',
    'Merkez admin': 'Merkez yöneticisi',
    'Merkez reviewer': 'Merkez inceleyicisi',
    'See the organization’s roles in 2earl’s apps, and who holds them':
      'Kurumun 2earl uygulamalarındaki rollerini ve bunlara kimlerin sahip olduğunu görme',
    'Give and take roles in 2earl’s apps, up to what you hold yourself':
      '2earl uygulamalarında, kendi sahip olduklarınızı aşmadan rol verme ve geri alma',
    'Create, change and delete the organization’s own roles':
      'Kurumun kendi rollerini oluşturma, değiştirme ve silme',
    'Roles in apps': 'Uygulamalardaki roller',
    'What your people may do in 2earl’s apps. Each person’s role in the organization gives them a starting set; here you give more, to people, directory groups or service accounts, for good or for a number of days. You can give only roles whose permissions you hold yourself.':
      'Kişilerinizin 2earl uygulamalarında neler yapabileceği. Herkesin kurumdaki rolü bir başlangıç kümesi verir; burada kişilere, dizin gruplarına veya hizmet hesaplarına süresiz ya da belirli gün sayısı için daha fazlasını verirsiniz. Yalnızca izinlerine kendiniz sahip olduğunuz rolleri verebilirsiniz.',
    Roles: 'Roller',
    'Given roles': 'Verilen roller',
    'Nobody has been given a role here.': 'Burada henüz kimseye rol verilmedi.',
    Who: 'Kime',
    'For how many days (empty: until taken back)': 'Kaç gün için (boş: geri alınana kadar)',
    'Why (optional, kept with the role)': 'Neden (isteğe bağlı, rolle birlikte saklanır)',
    'Give role': 'Rol ver',
    'Create role': 'Rol oluştur',
    'Description (optional)': 'Açıklama (isteğe bağlı)',
    Permissions: 'İzinler',
    'Built in': 'Hazır',
    'Owners give it': 'Sahipler verir',
    Yours: 'Sizin',
    'Take back': 'Geri al',
    Person: 'Kişi',
    'Directory group': 'Dizin grubu',
    'Service account': 'Hizmet hesabı',
    'Service accounts': 'Hizmet hesapları',
    'Create service account': 'Hizmet hesabı oluştur',
    'For your own servers and pipelines that call a 2earl service, such as KYC’s API. They get 15-minute access tokens at <0/>: with a key (a signed JWT), with a token from GitHub Actions, GitLab, Google Cloud or Kubernetes (no secret stored anywhere), or with a secret. An account acts for the organization, never for a person, and can do only what you tick here. Add a new credential before removing the old one, and the client ID never changes.':
      'KYC’nin API’si gibi bir 2earl hizmetini çağıran kendi sunucularınız ve işlem hatlarınız için. <0/> adresinden 15 dakikalık erişim belirteci alırlar: bir anahtarla (imzalı bir JWT), GitHub Actions, GitLab, Google Cloud ya da Kubernetes’in verdiği bir belirteçle (hiçbir yerde gizli anahtar saklanmaz) ya da bir gizli anahtarla. Bir hesap bir kişi adına değil, her zaman kurum adına çalışır ve yalnız burada işaretlediklerinizi yapabilir. Eskisini kaldırmadan önce yeni kimlik bilgisini ekleyin; istemci kimliği hiç değişmez.',
    'How the server proves who it is': 'Sunucu kim olduğunu nasıl kanıtlar',
    'Public key': 'Açık anahtar',
    '<0>Public key</0> (recommended). The server signs a short JWT with its private key; 2earl keeps only the public key. PEM, certificate, JWK or JWK set.':
      '<0>Açık anahtar</0> (önerilen). Sunucu kısa bir JWT’yi özel anahtarıyla imzalar; 2earl yalnız açık anahtarı saklar. PEM, sertifika, JWK ya da JWK kümesi.',
    'JWK set URL': 'JWK kümesi adresi',
    '<0>JWK set URL</0>. Like a public key, but 2earl reads your keys from your URL, so you rotate them without telling 2earl.':
      '<0>JWK kümesi adresi</0>. Açık anahtar gibi, ama 2earl anahtarlarınızı sizin adresinizden okur; anahtarları 2earl’a haber vermeden değiştirirsiniz.',
    'Federated identity': 'Birleşik kimlik',
    '<0>Federated identity</0>, no secret at all. GitHub Actions, GitLab CI, Google Cloud or a Kubernetes cluster gives your workload a token; 2earl exchanges it.':
      '<0>Birleşik kimlik</0>: hiç gizli anahtar yok. GitHub Actions, GitLab CI, Google Cloud ya da bir Kubernetes kümesi iş yükünüze bir belirteç verir; 2earl onu takas eder.',
    Secret: 'Gizli anahtar',
    '<0>Secret</0>. Shown once. Simplest, but a secret can leak: prefer a key.':
      '<0>Gizli anahtar</0>. Bir kez gösterilir. En basiti, ama sızabilir: anahtarı tercih edin.',
    'JWK set URL (https)': 'JWK kümesi adresi (https)',
    Issuer: 'Yayıncı',
    'GitHub Actions: https://token.actions.githubusercontent.com':
      'GitHub Actions: https://token.actions.githubusercontent.com',
    'GitLab CI/CD: https://gitlab.com': 'GitLab CI/CD: https://gitlab.com',
    'Google Cloud: https://accounts.google.com': 'Google Cloud: https://accounts.google.com',
    'Kubernetes: https://your-cluster-issuer.example':
      'Kubernetes: https://your-cluster-issuer.example',
    'Subject: exactly the token’s <0/>': 'Konu: belirtecin <0/> değeri, birebir',
    'repo:acme/payments:ref:refs/heads/main': 'repo:acme/payments:ref:refs/heads/main',
    'Audience: what your workload asks its token for (blank: <0/>)':
      'Hedef kitle: iş yükünüzün belirteci istediği değer (boş: <0/>)',
    'Label (optional)': 'Etiket (isteğe bağlı)',
    'Production 2026': 'Üretim 2026',
    'Only from these networks (optional, CIDR, one per line)':
      'Yalnız bu ağlardan (isteğe bağlı, CIDR, her satıra bir)',
    'Up to {0} accounts, each for one service, each with up to {1} credentials.':
      'En çok {0} hesap; her biri tek bir hizmet için ve en çok {1} kimlik bilgisiyle.',
    'Expires (optional)': 'Son geçerlilik (isteğe bağlı)',
    Disabled: 'Devre dışı',
    Credentials: 'Kimlik bilgileri',
    'Any one of them gets a token. To rotate: add the new one, switch your server to it, then remove the old one.':
      'Herhangi biri belirteç alır. Değiştirmek için: yenisini ekleyin, sunucunuzu ona geçirin, sonra eskisini kaldırın.',
    'Add a credential': 'Kimlik bilgisi ekle',
    'Add credential': 'Kimlik bilgisini ekle',
    'The last credential': 'Son kimlik bilgisi',
    'What it may do': 'Neler yapabilir',
    'Fewer permissions end its current tokens at once.':
      'İzinleri azaltmak mevcut belirteçlerini hemen sonlandırır.',
    'Only from these networks (CIDR, one per line; blank: anywhere)':
      'Yalnız bu ağlardan (CIDR, her satıra bir; boş: her yerden)',
    'Getting a token': 'Belirteç almak',
    'Disable or delete': 'Devre dışı bırak ya da sil',
    'Disable: end its tokens now': 'Devre dışı bırak: belirteçlerini şimdi sonlandır',
    'Enable again': 'Yeniden etkinleştir',
    'Delete the service account': 'Hizmet hesabını sil',
    '← Service accounts': '← Hizmet hesapları',
    'Credential added. Switch your server to it, then remove the old one.':
      'Kimlik bilgisi eklendi. Sunucunuzu ona geçirin, sonra eskisini kaldırın.',
    'Credential removed. It can’t get tokens any more.':
      'Kimlik bilgisi kaldırıldı. Artık belirteç alamaz.',
    'Disabled. Its tokens stopped working.':
      'Devre dışı bırakıldı. Belirteçleri çalışmayı bıraktı.',
    'Enabled again.': 'Yeniden etkinleştirildi.',
    'Saved.': 'Kaydedildi.',
    'Give the service account a name.': 'Hizmet hesabına bir ad verin.',
    'Choose a service.': 'Bir hizmet seçin.',
    'Tick at least one permission, all for one service.':
      'Hepsi tek bir hizmet için olmak üzere en az bir izin işaretleyin.',
    'Networks must be CIDR ranges (203.0.113.0/24) or addresses, at most 20.':
      'Ağlar CIDR aralıkları (203.0.113.0/24) ya da adresler olmalı, en çok 20.',
    'The key must be a public signing key (ES256, EdDSA or RS256) as PEM, a certificate, a JWK or a JWK set of up to 5 keys. Never paste a private key.':
      'Anahtar PEM, sertifika, JWK ya da en çok 5 anahtarlık bir JWK kümesi olarak açık bir imza anahtarı (ES256, EdDSA ya da RS256) olmalı. Asla özel anahtar yapıştırmayın.',
    'The JWK set URL must be https.': 'JWK kümesi adresi https olmalı.',
    'The issuer must be an https URL, as it appears in its tokens.':
      'Yayıncı, belirteçlerinde göründüğü gibi bir https adresi olmalı.',
    'Give the subject exactly as the token has it, without spaces or wildcards.':
      'Konuyu belirteçteki haliyle, boşluk ve joker karakter olmadan yazın.',
    'The audience can’t contain spaces.': 'Hedef kitle boşluk içeremez.',
    'The expiry must be in the future and within two years.':
      'Son geçerlilik gelecekte ve iki yıl içinde olmalı.',
    'Choose how the server proves who it is.':
      'Sunucunun kim olduğunu nasıl kanıtlayacağını seçin.',
    'That is the most there can be. Remove one first.':
      'Olabilecek en fazla sayıya ulaşıldı. Önce birini kaldırın.',
    'An account has at most two secrets. Remove the old one first.':
      'Bir hesabın en çok iki gizli anahtarı olur. Önce eskisini kaldırın.',
    'This is the account’s last credential. Add another first, or disable the account.':
      'Bu, hesabın son kimlik bilgisi. Önce başka birini ekleyin ya da hesabı devre dışı bırakın.',
    'The new secret.': 'Yeni gizli anahtar.',
    'Role given. It applies from their next request.':
      'Rol verildi. Bir sonraki isteklerinden itibaren geçerli.',
    'Role taken back. It ends at their next request.':
      'Rol geri alındı. Bir sonraki isteklerinde sona erer.',
    'Role created. Give it to people below.': 'Rol oluşturuldu. Aşağıdan kişilere verin.',
    'Role deleted, and taken back from everyone who had it.':
      'Rol silindi ve sahip olan herkesten geri alındı.',
    'You can’t give yourself a role. Ask another admin or owner.':
      'Kendinize rol veremezsiniz. Başka bir yöneticiye veya sahibe sorun.',
    'You can only give roles whose permissions you hold yourself.':
      'Yalnızca izinlerine kendiniz sahip olduğunuz rolleri verebilirsiniz.',
    'Only owners can give or take this role.': 'Bu rolü yalnızca sahipler verip geri alabilir.',
    'Your role in the organization doesn’t allow this.': 'Kurumdaki rolünüz buna izin vermiyor.',
    'They already have this role.': 'Bu role zaten sahipler.',
    'Service account deleted. Its tokens stop working within a minute.':
      'Hizmet hesabı silindi. Belirteçleri bir dakika içinde çalışmaz hale gelir.',
    'Roles in 2earl’s apps': '2earl uygulamalarındaki roller',
    'Admins and support get each app’s default staff role. Give more here, for one app: what it allows is listed with each role. A role ends when it runs out, when you take it back, or when the person leaves staff.':
      'Yöneticiler ve destek her uygulamanın varsayılan personel rolünü alır. Burada tek bir uygulama için daha fazlasını verin: her rolün neye izin verdiği yanında yazar. Rol, süresi dolduğunda, geri aldığınızda veya kişi personelden ayrıldığında sona erer.',
    'No app roles given beyond what staff roles give.':
      'Personel rollerinin verdiklerinin ötesinde uygulama rolü verilmedi.',
    'Role taken back.': 'Rol geri alındı.',
    'On behalf of': 'Adına',
    '<0>{0}</0>, your organization': '<0>{0}</0>, kurumunuz',
    Groups: 'Gruplar',
    'Give roles to several people at once. Your directory’s groups appear by themselves; these are groups you make here. Someone who leaves the organization leaves its groups.':
      'Rolleri aynı anda birkaç kişiye verin. Dizininizin grupları kendiliğinden görünür; bunlar burada oluşturduğunuz gruplardır. Kurumdan ayrılan kişi gruplarından da ayrılır.',
    'No groups made here.': 'Burada oluşturulmuş grup yok.',
    'New group': 'Yeni grup',
    'Create group': 'Grup oluştur',
    Add: 'Ekle',
    'Nobody yet.': 'Henüz kimse yok.',
    'Group created. Add people, then give it roles.':
      'Grup oluşturuldu. Kişi ekleyin, sonra ona rol verin.',
    'Group deleted, and its roles taken back.': 'Grup silindi ve rolleri geri alındı.',
    'Group changed. It applies from their next request.':
      'Grup değiştirildi. Bir sonraki isteklerinden itibaren geçerli.',
    'Only when… (optional)': 'Yalnızca şu durumda… (isteğe bağlı)',
    'They verified a second factor in the last 15 minutes':
      'Son 15 dakika içinde ikinci doğrulama adımını tamamladılarsa',
    'Their account is one the organization manages': 'Hesapları kurumun yönettiği bir hesapsa',
    'From these networks (CIDR, one per line)': 'Bu ağlardan (CIDR, her satıra bir tane)',
    'On these days and hours': 'Bu günlerde ve saatlerde',
    From: 'Başlangıç',
    To: 'Bitiş',
    'Time zone': 'Saat dilimi',
    'Check the conditions: networks as CIDR ranges, at least one day, and a “from” before “to”.':
      'Koşulları kontrol edin: ağlar CIDR aralığı olarak, en az bir gün ve “başlangıç” “bitiş”ten önce olmalı.',
    'Let 2earl staff into the organization for a while to help':
      '2earl personelinin yardım için bir süreliğine kuruma girmesine izin verme',
    'Asked for': 'İstenenler',
    Approve: 'Onayla',
    'Help from 2earl': '2earl’den yardım',
    '2earl staff can’t see your organization’s data in an app unless an owner lets them in, for a few hours, to help. They can then read and change nothing. Each time they look is in the activity.':
      '2earl personeli, bir sahip yardım için birkaç saatliğine izin vermedikçe kurumunuzun bir uygulamadaki verilerini göremez. İzin verildiğinde yalnızca okuyabilir, hiçbir şeyi değiştiremez. Her bakış etkinlikte görünür.',
    'Nobody from 2earl can see your data now.': 'Şu anda 2earl’den kimse verilerinizi göremez.',
    'End now': 'Şimdi bitir',
    'For how many hours (1 to 72)': 'Kaç saat için (1 ile 72 arası)',
    'What they should help with': 'Neye yardım etmeliler',
    'Let 2earl in': '2earl’e izin ver',
    'What you may do in 2earl’s apps': '2earl uygulamalarında neler yapabileceğiniz',
    'Ask for a role': 'Rol iste',
    'For a while, with a reason. The organization’s owners and admins decide.':
      'Bir süreliğine ve bir gerekçeyle. Kararı kurumun sahipleri ve yöneticileri verir.',
    'For how many hours (1 to 720)': 'Kaç saat için (1 ile 720 arası)',
    Why: 'Neden',
    Ask: 'İste',
    'Asked. The organization’s owners and admins decide.':
      'İstendi. Kararı kurumun sahipleri ve yöneticileri verir.',
    'Request withdrawn.': 'İstek geri çekildi.',
    'Approved. They have the role until the hours run out.':
      'Onaylandı. Süre dolana kadar role sahipler.',
    'Denied.': 'Reddedildi.',
    '2earl staff can now look, and change nothing, until the time runs out.':
      '2earl personeli artık süre dolana kadar bakabilir, hiçbir şeyi değiştiremez.',
    '2earl staff can’t look any more.': '2earl personeli artık bakamaz.',
    'Start and finish reviews of the roles given in the organization':
      'Kurumda verilen rollerin incelemelerini başlatma ve bitirme',
    'Access review': 'Erişim incelemesi',
    'Check every role given in 2earl’s apps: keep it or remove it. Finishing takes back what was marked remove and leaves the rest as it is.':
      '2earl uygulamalarında verilen her rolü kontrol edin: tutun ya da kaldırın. Bitirmek, kaldır olarak işaretlenenleri geri alır, gerisini olduğu gibi bırakır.',
    'No review yet.': 'Henüz inceleme yok.',
    'Finish the review': 'İncelemeyi bitir',
    'Start a review': 'İnceleme başlat',
    'Why can they?': 'Neden yapabiliyorlar?',
    Keep: 'Tut',
    'Not answered': 'Yanıtlanmadı',
    'Nothing: they may do nothing in this app.': 'Hiçbir şey: bu uygulamada hiçbir şey yapamazlar.',
    'Access review and why someone may do something':
      'Erişim incelemesi ve birinin neden bir şeyi yapabildiği',
    // Admin overview, navigation and the redesigned admin and organization pages.
    People: 'Kişiler',
    Customers: 'Müşteriler',
    Platform: 'Platform',
    Owners: 'Sahipler',
    Admins: 'Yöneticiler',
    Auditors: 'Denetçiler',
    'What needs you now, and 2earl at a glance.': 'Şu an sizi bekleyenler ve bir bakışta 2earl.',
    'Needs attention': 'İlgilenilmesi gerekenler',
    'First-party permissions are only reported: enforce them when only strangers are listed':
      'Birinci taraf izinleri yalnızca raporlanıyor: listede yalnızca yabancılar kaldığında zorunlu kılın',
    'First-party permissions are only reported ({0} reports this week): enforce them when only strangers are listed':
      'Birinci taraf izinleri yalnızca raporlanıyor (bu hafta {0} rapor): listede yalnızca yabancılar kaldığında zorunlu kılın',
    '{0} setup invitation is waiting': '{0} kurulum daveti bekliyor',
    '{0} setup invitations are waiting': '{0} kurulum daveti bekliyor',
    'Customer organizations': 'Müşteri kurumlar',
    '2earl’s apps': '2earl’ın uygulamaları',
    '{0} customer': '{0} müşteri',
    '{0} customers': '{0} müşteri',
    '{0} suspended': '{0} askıda',
    'No team yet': 'Henüz ekip yok',
    'Its team': 'Ekibi',
    'By invitation': 'Davetle',
    Reporting: 'Raporlanıyor',
    'Latest in the security log': 'Güvenlik kaydında son olanlar',
    'App team created': 'Uygulama ekibi oluşturuldu',
    'The whole log': 'Kaydın tamamı',
    'Everyone with a 2earl account. Signing someone out ends their sessions and disconnects their apps; suspending also stops them signing in again.':
      '2earl hesabı olan herkes. Birinin oturumunu kapatmak oturumlarını sonlandırır ve uygulamalarının bağlantısını keser; askıya almak ayrıca yeniden giriş yapmasını da engeller.',
    '{0} account': '{0} hesap',
    '{0} accounts': '{0} hesap',
    'Signs in with {0}': 'Giriş yöntemi: {0}',
    'Second factor on': 'İkinci doğrulama adımı açık',
    'Last sign-in {0} UTC': 'Son giriş {0} UTC',
    'its own pages': 'kendi sayfalarında',
    'You: change your account on <0>its own pages</0>.':
      'Siz: hesabınızı <0>kendi sayfalarında</0> değiştirin.',
    'Every company or institution that uses 2earl’s apps is one organization. Suspending one freezes it: members can only leave, and the apps stop seeing it.':
      '2earl uygulamalarını kullanan her şirket ya da kurum bir kurumdur. Bir kurumu askıya almak onu dondurur: üyeler yalnızca ayrılabilir ve uygulamalar onu artık görmez.',
    'The person you invite signs in with that address (or creates an account with it), names the organization and becomes its owner. Then turn on the apps it has an agreement for.':
      'Davet ettiğiniz kişi o adresle giriş yapar (ya da onunla hesap oluşturur), kuruma ad verir ve sahibi olur. Ardından kurumun sözleşmesi olan uygulamaları açın.',
    'Email address of its future owner': 'Gelecekteki sahibinin e-posta adresi',
    'Make one yourself instead': 'Bunun yerine kendiniz oluşturun',
    'Owners: {0}': 'Sahipler: {0}',
    'No domains': 'Alan adı yok',
    Open: 'Aç',
    More: 'Daha fazla',
    '{0} waiting': '{0} bekliyor',
    'App teams': 'Uygulama ekipleri',
    'Each app can have one team: an organization whose members are the app’s staff. Its owners invite people and give them the app’s roles there, without making them 2earl staff.':
      'Her uygulamanın bir ekibi olabilir: üyeleri uygulamanın çalışanları olan bir kurum. Sahipleri kişileri davet eder ve onları 2earl personeli yapmadan orada uygulamanın rollerini verir.',
    'No team': 'Ekip yok',
    'Its staff are 2earl staff with roles given on Staff.':
      'Çalışanları, Ekip sayfasında rol verilmiş 2earl personelidir.',
    'Make the team': 'Ekibi oluştur',
    '{0} team': '{0} ekibi',
    '{0} (suspended)': '{0} (askıda)',
    '{0} (owner)': '{0} (sahip)',
    'Opening this page shows in the organization’s activity as 2earl staff (not who).':
      'Bu sayfayı açmak, kurumun etkinliğinde 2earl personeli olarak görünür (kim olduğu değil).',
    'Turn an app on once the agreement with the organization is in place. While it’s on, the organization’s people have the app’s roles; suspended, they have none until you resume it.':
      'Kurumla sözleşme yapıldığında bir uygulamayı açın. Açıkken kurumun kişileri uygulamanın rollerine sahiptir; askıdayken siz devam ettirene kadar hiçbirine sahip değildir.',
    'In use': 'Kullanımda',
    'Turn off…': 'Kapat…',
    'Turn off': 'Kapat',
    'This is {0}’s team: its members are the app’s staff. Its owners and admins give them the app’s roles on the organization’s <0>Roles in apps</0> page. A team is never a customer.':
      'Bu, {0} ekibidir: üyeleri uygulamanın çalışanlarıdır. Sahipleri ve yöneticileri onlara uygulamanın rollerini kurumun <0>Uygulamalardaki roller</0> sayfasında verir. Bir ekip asla müşteri değildir.',
    'Whether anyone can make a 2earl account, or only the people you invite.':
      'Herkesin mi, yoksa yalnızca davet ettiğiniz kişilerin mi 2earl hesabı oluşturabileceği.',
    'Who can create an account': 'Kimler hesap oluşturabilir',
    'New accounts need an invitation below. Accounts that already exist keep working.':
      'Yeni hesaplar için aşağıdan davet gerekir. Var olan hesaplar çalışmaya devam eder.',
    'Open sign-up to everyone': 'Kaydı herkese aç',
    'Email address to invite': 'Davet edilecek e-posta adresi',
    'A Google address is pinned to that Google account at its first sign-in. Withdrawing an invitation doesn’t sign anyone out; suspend the user for that.':
      'Bir Google adresi ilk girişte o Google hesabına bağlanır. Daveti geri çekmek kimsenin oturumunu kapatmaz; bunun için kullanıcıyı askıya alın.',
    'Verify an app': 'Bir uygulamayı doğrula',
    'Register an app': 'Bir uygulama kaydet',
    'First-party permissions': 'Birinci taraf izinleri',
    '<0>Reporting</0> Each 2earl app’s own sign-in permission is for that app only. Nothing is refused yet; apps that would be are listed below. Enforce once only strangers are listed.':
      '<0>Raporlanıyor</0> Her 2earl uygulamasının kendi giriş izni yalnızca o uygulama içindir. Henüz hiçbir şey reddedilmiyor; reddedilecek uygulamalar aşağıda listelenir. Listede yalnızca yabancılar kaldığında zorunlu kılın.',
    'No app asked for another app’s permissions in the last 7 days.':
      'Son 7 günde hiçbir uygulama başka bir uygulamanın izinlerini istemedi.',
    Enforce: 'Zorunlu kıl',
    'Create resource server credentials': 'Kaynak sunucusu kimlik bilgileri oluştur',
    'Authorization API over HTTP': 'HTTP üzerinden yetkilendirme API’si',
    'Off.': 'Kapalı.',
    'With these credentials a resource server can also ask what someone may do in its own service (OpenID AuthZEN, <0/>). <1>Off.</1>':
      'Bu kimlik bilgileriyle bir kaynak sunucusu, birinin kendi hizmetinde neler yapabileceğini de sorabilir (OpenID AuthZEN, <0/>). <1>Kapalı.</1>',
    'Sign-ins, changes to accounts and organizations, and what staff did. Kept for 90 days.':
      'Girişler, hesaplarda ve kurumlarda yapılan değişiklikler ve personelin yaptıkları. 90 gün saklanır.',
    'The latest {0} of at most {1} events, times in UTC':
      'En fazla {1} olaydan son {0} tanesi, saatler UTC',
    org: 'kurum',
    kind: 'tür',
    service: 'hizmet',
    method: 'yöntem',
    'Who runs 2earl with you. Only you, the owner, change who is staff; staff need a second factor. An app’s own staff can instead be members of its team (Organizations → App teams).':
      '2earl’ı sizinle birlikte yönetenler. Kimin personel olduğunu yalnızca siz, sahip olarak, değiştirirsiniz; personelin ikinci doğrulama adımı olmalıdır. Bir uygulamanın kendi çalışanları bunun yerine o uygulamanın ekibine üye olabilir (Kurumlar → Uygulama ekipleri).',
    'Runs 2earl: users, sign-up, organizations and their apps, registered apps. Can’t change who is staff or act on other staff.':
      '2earl’ı yönetir: kullanıcılar, kayıt, kurumlar ve uygulamaları, kayıtlı uygulamalar. Kimin personel olduğunu değiştiremez ve diğer personel üzerinde işlem yapamaz.',
    'Helps people and organizations: sees users, organizations and the security log, signs a person out everywhere, sends a waiting invitation again.':
      'Kişilere ve kurumlara yardım eder: kullanıcıları, kurumları ve güvenlik kaydını görür, bir kişinin her yerdeki oturumunu kapatır, bekleyen bir daveti yeniden gönderir.',
    'Admins and support get each app’s default staff role. Give more here, for one app. A role ends when it runs out, when you take it back, or when the person leaves staff.':
      'Yöneticiler ve destek, her uygulamanın varsayılan personel rolünü alır. Buradan tek bir uygulama için daha fazlasını verin. Bir rol süresi dolduğunda, siz geri aldığınızda ya da kişi personellikten ayrıldığında sona erer.',
    'Give an app role': 'Uygulama rolü ver',
    'What each role allows': 'Her rolün izin verdikleri',
    'What your people may do in the 2earl apps your organization uses. Give more to people, groups or service accounts, for good or for some days; you can give only what you hold yourself.':
      'Kişilerinizin, kurumunuzun kullandığı 2earl uygulamalarında neler yapabileceği. Kişilere, gruplara ya da hizmet hesaplarına kalıcı olarak ya da birkaç günlüğüne daha fazlasını verin; yalnızca kendinizde olanı verebilirsiniz.',
    'Access review and “why can they?”': 'Erişim incelemesi ve “neden yapabiliyorlar?”',
    '{0} role given': '{0} rol verildi',
    '{0} roles given': '{0} rol verildi',
    'Everyone starts with what their role in the organization gives; roles given here add to it.':
      'Herkes, kurumdaki rolünün verdikleriyle başlar; burada verilen roller buna eklenir.',
    'Nobody has been given a role here yet: everyone has what their role in the organization gives.':
      'Burada henüz kimseye rol verilmedi: herkes kurumdaki rolünün verdiklerine sahip.',
    'Give a role in {0}': '{0} içinde rol ver',
    '{0}’s roles and what they allow': '{0} rolleri ve izin verdikleri',
    'Create a role for {0}': '{0} için rol oluştur',
    Mon: 'Pzt',
    Tue: 'Sal',
    Wed: 'Çar',
    Thu: 'Per',
    Fri: 'Cum',
    Sat: 'Cmt',
    Sun: 'Paz',
    '{0}: roles in apps': '{0}: uygulamalardaki roller',
    '{0}: access review': '{0}: erişim incelemesi',
    'HR sync': 'İK eşitlemesi',
    'Onboarding backend': 'İşe alım arka ucu',
    'For your own servers that call a 2earl service, such as KYC’s API. A server gets a 15-minute access token at <0/> with <1/>, its client ID, and its secret or a JWT signed with its own key. It acts for the organization, never for a person, and can do only what you tick here.':
      'Bir 2earl hizmetini çağıran kendi sunucularınız için, örneğin KYC’nin API’si. Bir sunucu, <0/> adresinden <1/> ile, istemci kimliği ve gizli anahtarı ya da kendi anahtarıyla imzalanmış bir JWT ile 15 dakikalık bir erişim belirteci alır. Bir kişi adına değil, her zaman kurum adına hareket eder ve yalnızca burada işaretlediklerinizi yapabilir.',
    'Public keys (optional): a JWK set for signed JWTs instead of a secret':
      'Açık anahtarlar (isteğe bağlı): gizli anahtar yerine imzalı JWT’ler için bir JWK kümesi',
    'Up to 20 accounts, each for one service. Deleting one ends its tokens within a minute.':
      'Her biri tek bir hizmet için en fazla 20 hesap. Birini silmek belirteçlerini bir dakika içinde sonlandırır.',
    '{0} stops using {1}: its people lose every permission there at once. Their roles stay, and count again if you turn it back on.':
      '{0}, {1} kullanımını bırakır: kişileri oradaki tüm izinlerini hemen kaybeder. Rolleri kalır ve uygulamayı yeniden açarsanız tekrar geçerli olur.',
    'Any other app asking for one is refused.': 'Bunu isteyen başka her uygulama reddedilir.',
    'Nothing is refused yet; apps that would be are listed below. Enforce once only strangers are listed.':
      'Henüz hiçbir şey reddedilmiyor; reddedilecek uygulamalar aşağıda listelenir. Listede yalnızca yabancılar kaldığında zorunlu kılın.',
    '<0>Enforced</0> Each 2earl app’s own sign-in permission is for that app only. Any other app asking for one is refused.':
      '<0>Zorunlu</0> Her 2earl uygulamasının kendi giriş izni yalnızca o uygulama içindir. Bunu isteyen başka her uygulama reddedilir.',
    Anyone: 'Herkes',
    Enforced: 'Zorunlu',
    'Anyone can create an account with Google or an email code. Invitations below aren’t checked.':
      'Herkes Google ya da bir e-posta koduyla hesap oluşturabilir. Aşağıdaki davetlere bakılmaz.',
    'Everyone with a 2earl account. Signing someone out ends their sessions and disconnects their apps; they can sign in again at once. Admins suspend and delete accounts.':
      '2earl hesabı olan herkes. Birinin oturumunu kapatmak oturumlarını sonlandırır ve uygulamalarının bağlantısını keser; hemen yeniden giriş yapabilir. Hesapları yöneticiler askıya alır ve siler.',
    'Never signed in': 'Hiç giriş yapmadı',
    'No events.': 'Olay yok.',
    'No invitations.': 'Davet yok.',
    'No organizations yet. Invite the first one above.':
      'Henüz kurum yok. İlkini yukarıdan davet edin.',
    'No owner': 'Sahibi yok',
    'No second factor': 'İkinci doğrulama adımı yok',
    'Not signed in yet': 'Henüz giriş yapmadı',
    'Not used': 'Kullanılmıyor',
    'Nothing needs attention.': 'İlgilenilmesi gereken bir şey yok.',
    'Owners and admins of 2earl invite organizations. You can send one that is still waiting again.':
      'Kurumları 2earl’ın sahipleri ve yöneticileri davet eder. Hâlâ bekleyen bir daveti yeniden gönderebilirsiniz.',
    'Security rules set': 'Güvenlik kuralları belirlendi',
    'Setup invitations': 'Kurulum davetleri',
    'Setup invitations {0}': 'Kurulum davetleri {0}',
    'Until taken back': 'Geri alınana kadar',
    'Until {0}': '{0} tarihine kadar',
    'Uses no app yet': 'Henüz hiçbir uygulamayı kullanmıyor',
    'You are <0>{0}</0>': 'Rolünüz: <0>{0}</0>',
    '{0} loses the admin area and every app role given as staff. They keep their account and are told by email.':
      '{0}, yönetim alanını ve personel olarak verilen tüm uygulama rollerini kaybeder. Hesabı kalır ve e-postayla bilgilendirilir.',
    'Turn on {0}': '{0} uygulamasını aç',
    'Make a group': 'Grup oluştur',
    '{0} open invitation': '{0} açık davet',
    // The dashboard layout (2EARL_THEME) and the account overview's security checkup.
    'Skip to content': 'İçeriğe geç',
    Breadcrumb: 'Konum',
    'Account menu': 'Hesap menüsü',
    'Your account needs a second factor': 'Hesabınızın ikinci doğrulama adımına ihtiyacı var',
    'Your account is well protected': 'Hesabınız iyi korunuyor',
    'One thing would make your account safer': 'Hesabınızı daha güvenli yapacak bir şey var',
    '{0} things would make your account safer': 'Hesabınızı daha güvenli yapacak {0} şey var',
    'Security checkup: what protects your 2earl account, and what’s left to do.':
      'Güvenlik kontrolü: 2earl hesabınızı neyin koruduğu ve geriye ne kaldığı.',
    'Someone who gets into your Google account or email could get into 2earl. A passkey stops them.':
      'Google hesabınıza ya da e-postanıza giren biri 2earl’a da girebilir. Bir geçiş anahtarı bunu engeller.',
    'It can’t be phished, and it signs you in in one step.':
      'Oltalama ile ele geçirilemez ve sizi tek adımda giriş yaptırır.',
    'No recovery codes left': 'Kurtarma kodu kalmadı',
    'Few recovery codes left': 'Az kurtarma kodu kaldı',
    'They get you in if you lose your passkey or phone. Create a new set and keep it safe.':
      'Geçiş anahtarınızı ya da telefonunuzu kaybederseniz sizi içeri alırlar. Yeni bir set oluşturun ve güvenle saklayın.',
    'Recovery codes ready': 'Kurtarma kodları hazır',
    'Passkey added': 'Geçiş anahtarı eklendi',
    'Signed in on another device': 'Başka bir cihazda oturum açık',
    'Signed in on {0} other devices': '{0} başka cihazda oturum açık',
    'Check that you know each one, and sign out the ones you don’t use.':
      'Her birini tanıdığınızdan emin olun ve kullanmadıklarınızın oturumunu kapatın.',
    'Add a second way to sign in': 'İkinci bir giriş yolu ekleyin',
    'If you lose access to it, another way keeps your account reachable.':
      'Ona erişiminizi kaybederseniz, başka bir yol hesabınızı erişilebilir tutar.',
    'Add one': 'Ekle',
    '{0} signed in': '{0} oturum açık',
    'All organizations': 'Tüm kurumlar',
    'Member since {0} · Signs in with {1}': '{0} tarihinden beri üye · Giriş yöntemi: {1}',
    'How you get into your account, and what stops anyone else from doing so.':
      'Hesabınıza nasıl girdiğiniz ve başkalarının girmesini neyin engellediği.',
    '{0} way': '{0} yol',
    '{0} ways': '{0} yol',
    On: 'Açık',
    'None yet': 'Henüz yok',
    '{0} added': '{0} eklendi',
    '{0} of 10 left': '10 koddan {0} kaldı',
    'No apps are connected': 'Bağlı uygulama yok',
    'When you allow an app to act for you, it appears here and you can disconnect it at any time.':
      'Bir uygulamanın sizin adınıza işlem yapmasına izin verdiğinizde burada görünür ve bağlantısını istediğiniz zaman kesebilirsiniz.',
    'Delete the organization': 'Kurumu sil',
    'What you’ll set': 'Ayarlayacaklarınız',
    'You’re not in an organization yet': 'Henüz bir kurumda değilsiniz',
    'Signed in as <0>{0}</0>': 'Oturum açan: <0>{0}</0>',
    'Not you? Sign out': 'Siz değil misiniz? Oturumu kapatın',
    'Create one, or invite someone to set one up from the admin pages.':
      'Bir tane oluşturun ya da yönetim sayfalarından birini kurum kurmaya davet edin.',
    'Accept an invitation someone sends you. Organizations are set up by invitation from 2earl.':
      'Size gönderilen bir daveti kabul edin. Kurumlar 2earl’ün davetiyle kurulur.',
    // The guide (DESIGN §4.37) and sign-in methods (§4.36).
    Guide: 'Kılavuz',
    'Admin guide': 'Yönetim kılavuzu',
    Help: 'Yardım',
    'What each page of your account is for, and what happens when you change something there.':
      'Hesabınızın her sayfasının ne işe yaradığı ve orada bir şeyi değiştirdiğinizde ne olduğu.',
    'On this page': 'Bu sayfada',
    'Words used here': 'Burada geçen kavramlar',
    'When something happens': 'Bir şey olduğunda',
    'What you can do': 'Neler yapabilirsiniz',
    'Good to know': 'Bilmekte fayda var',
    'Open this page': 'Bu sayfayı aç',
    'Your 2earl account': '2earl hesabınız',
    'One account signs you in to every 2earl service: Emanet, KYC, Prompt Share and the apps you connect. You never get a password from 2earl.':
      'Tek bir hesap, tüm 2earl hizmetlerine giriş yapmanızı sağlar: Emanet, KYC, Prompt Share ve bağladığınız uygulamalar. 2earl size asla parola vermez.',
    'Sign in with Google, with a code we email you, or with a passkey once you’ve added one.':
      'Google ile, e-postayla gönderdiğimiz bir kodla ya da eklediğiniz bir geçiş anahtarıyla giriş yapın.',
    'Type your work address on the sign-in page: if your organization connected its own sign-in, you go straight there.':
      'Giriş sayfasına iş adresinizi yazın: kurumunuz kendi giriş sistemini bağladıysa doğrudan oraya yönlendirilirsiniz.',
    'Use the menu on the left to move between the parts of your account; the Guide link at the top opens the part you’re on.':
      'Hesabınızın bölümleri arasında soldaki menüyle gezinin; üstteki Kılavuz bağlantısı bulunduğunuz bölümü açar.',
    'Signing in to one 2earl service signs you in to the others in the same browser.':
      'Bir 2earl hizmetine giriş yaptığınızda, aynı tarayıcıda diğerlerine de giriş yapmış olursunuz.',
    'If your organization manages your account, some settings are decided by it, and the page says so.':
      'Hesabınızı kurumunuz yönetiyorsa bazı ayarları o belirler; sayfa bunu belirtir.',
    'Your account at a glance. The security checkup at the top says in one line how safe the account is and lists what is left to do, most important first.':
      'Bir bakışta hesabınız. Üstteki güvenlik kontrolü hesabın ne kadar güvende olduğunu tek satırda söyler ve yapılacakları en önemliden başlayarak listeler.',
    'Follow a recommendation with its button: add a second factor, add a passkey, create new recovery codes, review your devices.':
      'Bir öneriyi düğmesiyle uygulayın: ikinci doğrulama adımı ekleyin, geçiş anahtarı ekleyin, yeni kurtarma kodları oluşturun, cihazlarınızı inceleyin.',
    'Open the cards below to go to your second factor, devices, connected apps and organizations.':
      'İkinci doğrulama adımınıza, cihazlarınıza, bağlı uygulamalarınıza ve kurumlarınıza gitmek için alttaki kartları açın.',
    'Red means do it now, amber means soon, blue is worth a look. Green means there is nothing to do.':
      'Kırmızı hemen yapın, sarı yakında yapın, mavi göz atmaya değer demektir. Yeşil, yapılacak bir şey olmadığı anlamına gelir.',
    'How you get into your account, and what stops someone else from doing so even if they get into your email or Google account.':
      'Hesabınıza nasıl girdiğiniz ve e-postanıza ya da Google hesabınıza girse bile başkasının girmesini neyin engellediği.',
    'Add another way to sign in (Google or an email address), or remove one you don’t use.':
      'Başka bir giriş yolu ekleyin (Google ya da bir e-posta adresi) veya kullanmadığınızı kaldırın.',
    'Add a passkey: your fingerprint, face, screen lock or a security key. It is the safest second factor and also signs you in on its own.':
      'Geçiş anahtarı ekleyin: parmak iziniz, yüzünüz, ekran kilidiniz ya da bir güvenlik anahtarı. En güvenli ikinci doğrulama adımıdır ve tek başına da giriş yaptırır.',
    'Set up an authenticator app that shows six-digit codes.':
      'Altı haneli kodlar gösteren bir doğrulama uygulaması kurun.',
    'Create new recovery codes, and read the recent activity of your account.':
      'Yeni kurtarma kodları oluşturun ve hesabınızın son etkinliğini okuyun.',
    'Keep your recovery codes somewhere safe, outside this browser: they get you in if you lose your passkey or phone.':
      'Kurtarma kodlarınızı bu tarayıcının dışında güvenli bir yerde saklayın: geçiş anahtarınızı ya da telefonunuzu kaybederseniz sizi içeri alırlar.',
    'Every browser where your account is signed in, with when it was last used.':
      'Hesabınızın oturum açık olduğu her tarayıcı ve en son ne zaman kullanıldığı.',
    'Sign out a device you don’t recognise, or all devices except this one.':
      'Tanımadığınız bir cihazın ya da bu cihaz dışındaki tüm cihazların oturumunu kapatın.',
    'Signing a device out doesn’t disconnect apps. Disconnect them under Connected apps.':
      'Bir cihazın oturumunu kapatmak uygulamaların bağlantısını kesmez. Onları Bağlı uygulamalar bölümünden kesin.',
    'If you see a device that isn’t yours, sign it out, then add a second factor.':
      'Size ait olmayan bir cihaz görürseniz oturumunu kapatın, ardından ikinci doğrulama adımı ekleyin.',
    'Apps you allowed to act for you, such as an AI assistant using the 2earl MCP gateway, and what each may do.':
      'Sizin adınıza işlem yapmasına izin verdiğiniz uygulamalar (örneğin 2earl MCP geçidini kullanan bir yapay zekâ asistanı) ve her birinin neler yapabileceği.',
    'Disconnect an app: its access ends within about a minute.':
      'Bir uygulamanın bağlantısını kesin: erişimi yaklaşık bir dakika içinde sona erer.',
    'An app only gets what you ticked on the page that asked you. A new permission means asking you again.':
      'Bir uygulama yalnızca size soran sayfada işaretlediklerinizi alır. Yeni bir izin için size yeniden sorulur.',
    'The companies and teams you belong to. An organization uses 2earl’s apps together, and its people have roles in it.':
      'Üyesi olduğunuz şirketler ve ekipler. Bir kurum 2earl uygulamalarını birlikte kullanır ve kişilerinin kurumda rolleri vardır.',
    'Members: invite people, change their role, remove them.':
      'Üyeler: kişileri davet edin, rollerini değiştirin, çıkarın.',
    'Activity: see what changed in the organization, and stream it to your own systems.':
      'Etkinlik: kurumda neyin değiştiğini görün ve bunu kendi sistemlerinize aktarın.',
    'Roles in apps: give people more than their role gives in an app, for good or for some days.':
      'Uygulamalardaki roller: kişilere bir uygulamada rollerinin verdiğinden fazlasını kalıcı olarak ya da birkaç günlüğüne verin.',
    'Domains &amp; SSO: verify your domain, manage your people’s accounts, connect your own sign-in and directory.':
      'Alan adları ve SSO: alan adınızı doğrulayın, kişilerinizin hesaplarını yönetin, kendi giriş sisteminizi ve dizininizi bağlayın.',
    'Settings: rename the organization, create API keys and service accounts, leave or delete it.':
      'Ayarlar: kurumu yeniden adlandırın, API anahtarları ve hizmet hesapları oluşturun, kurumdan ayrılın ya da kurumu silin.',
    'Owners can do everything. Admins manage members. Members use the apps. Auditors can look at everything and change nothing.':
      'Sahipler her şeyi yapabilir. Yöneticiler üyeleri yönetir. Üyeler uygulamaları kullanır. Denetçiler her şeye bakabilir, hiçbir şeyi değiştiremez.',
    'What you can do in an app (Emanet, KYC) comes from your role here; the Roles in apps page shows exactly what.':
      'Bir uygulamada (Emanet, KYC) neler yapabileceğiniz buradaki rolünüzden gelir; Uygulamalardaki roller sayfası tam olarak neler olduğunu gösterir.',
    'Download one file with your profile, sign-ins, devices, apps, organizations and what 2earl services hold about you.':
      'Profiliniz, girişleriniz, cihazlarınız, uygulamalarınız, kurumlarınız ve 2earl hizmetlerinin sizinle ilgili tuttuklarıyla tek bir dosya indirin.',
    'Delete your account here and in every 2earl service.':
      'Hesabınızı burada ve tüm 2earl hizmetlerinde silin.',
    'Deleting can’t be undone. You’ll confirm it on the next page.':
      'Silme işlemi geri alınamaz. Bir sonraki sayfada onaylayacaksınız.',
    Passkey: 'Geçiş anahtarı',
    'A key that lives on your device and unlocks with your fingerprint, face or screen lock. It works only on login.2earl.com, so a fake site can’t use it.':
      'Cihazınızda duran ve parmak iziniz, yüzünüz ya da ekran kilidinizle açılan bir anahtar. Yalnızca login.2earl.com’da çalışır; bu yüzden sahte bir site onu kullanamaz.',
    'Something only you have, asked for after you sign in: a passkey or an authenticator app.':
      'Giriş yaptıktan sonra istenen, yalnızca sizde olan bir şey: bir geçiş anahtarı ya da bir doğrulama uygulaması.',
    'Ten one-time codes that replace your second factor if you lose it. Each works once.':
      'İkinci doğrulama adımınızı kaybederseniz onun yerine geçen on tek kullanımlık kod. Her biri bir kez çalışır.',
    'Connected app': 'Bağlı uygulama',
    'An app you allowed to use your 2earl account, within what you allowed.':
      '2earl hesabınızı, izin verdiğiniz kadarıyla kullanmasına izin verdiğiniz bir uygulama.',
    'Single sign-on (SSO)': 'Çoklu oturum açma (SSO)',
    'Signing in through your organization’s own system (Okta, Microsoft Entra ID, Google Workspace) instead of 2earl’s.':
      '2earl’ün yerine kurumunuzun kendi sistemiyle (Okta, Microsoft Entra ID, Google Workspace) giriş yapmak.',
    'An account at your company’s domain that your company can require its single sign-on for, deactivate or delete.':
      'Şirketinizin alan adındaki, şirketinizin kendi çoklu oturum açmasını zorunlu kılabileceği, devre dışı bırakabileceği ya da silebileceği bir hesap.',
    'I lost my phone or my security key.': 'Telefonumu ya da güvenlik anahtarımı kaybettim.',
    'Sign in and use a recovery code when you’re asked for your second factor. Then remove the lost one under Sign-in &amp; security and add a new one.':
      'Giriş yapın ve ikinci doğrulama adımınız istendiğinde bir kurtarma kodu kullanın. Ardından kaybolanı Giriş ve güvenlik bölümünden kaldırıp yenisini ekleyin.',
    'I see a device I don’t know.': 'Tanımadığım bir cihaz görüyorum.',
    'Sign it out under Devices, check your ways to sign in, and add a passkey.':
      'Cihazlar bölümünden oturumunu kapatın, giriş yollarınızı kontrol edin ve bir geçiş anahtarı ekleyin.',
    'My work address sends me to my company’s sign-in, and it isn’t working.':
      'İş adresim beni şirketimin giriş sayfasına gönderiyor ve o çalışmıyor.',
    'On the single sign-on page, choose “Send me a code by email instead”. Your organization’s rules decide whether that lets you in.':
      'Çoklu oturum açma sayfasında “Bunun yerine e-postayla kod gönder” seçeneğini seçin. Bunun sizi içeri alıp almayacağına kurumunuzun kuralları karar verir.',
    'How do I leave an organization?': 'Bir kurumdan nasıl ayrılırım?',
    'Open it, go to Settings and choose Leave. If you’re its only owner, make someone else an owner first.':
      'Kurumu açın, Ayarlar’a gidin ve Ayrıl’ı seçin. Tek sahibiyseniz önce başka birini sahip yapın.',
    'Sign-in methods': 'Giriş yöntemleri',
    'How 2earl is run from here: what each admin page is for, and what to do in the situations that come up.':
      '2earl’ün buradan nasıl yönetildiği: her yönetim sayfasının ne işe yaradığı ve karşılaşılan durumlarda ne yapılacağı.',
    'Start here. “Needs attention” lists what is waiting for staff; the numbers and the apps show how 2earl stands.':
      'Buradan başlayın. “İlgilenilmesi gerekenler” personeli bekleyenleri listeler; sayılar ve uygulamalar 2earl’ün durumunu gösterir.',
    'Open an item in “Needs attention” to go where it is handled.':
      '“İlgilenilmesi gerekenler” içindeki bir maddeyi açarak işlendiği yere gidin.',
    'See each app’s customers and team, the settings that matter and the latest security events.':
      'Her uygulamanın müşterilerini ve ekibini, önemli ayarları ve son güvenlik olaylarını görün.',
    'An empty “Needs attention” means nothing is waiting for you.':
      'Boş bir “İlgilenilmesi gerekenler”, sizi bekleyen bir şey olmadığı anlamına gelir.',
    'Everyone with a 2earl account.': '2earl hesabı olan herkes.',
    'Find someone by email address or name.': 'Birini e-posta adresine ya da adına göre bulun.',
    'Sign someone out everywhere: their sessions end and their apps are disconnected; they can sign in again.':
      'Birinin her yerdeki oturumunu kapatın: oturumları sona erer ve uygulamalarının bağlantısı kesilir; yeniden giriş yapabilir.',
    'Suspend an account so it can’t sign in, reactivate it, reset its second factor or delete it.':
      'Bir hesabı giriş yapamaması için askıya alın, yeniden etkinleştirin, ikinci doğrulama adımını sıfırlayın ya da silin.',
    'Support can sign people out; only admins and the owner suspend, reset and delete.':
      'Destek kişilerin oturumunu kapatabilir; askıya alma, sıfırlama ve silmeyi yalnızca yöneticiler ve sahip yapar.',
    'Every action is in the security log, and the person is told by email.':
      'Her işlem güvenlik kaydında yer alır ve kişiye e-postayla bildirilir.',
    'Who runs 2earl with you, and what each of them may do.':
      '2earl’ü sizinle birlikte kimlerin yönettiği ve her birinin neler yapabileceği.',
    'Make an existing account Admin or Support, or take that back.':
      'Var olan bir hesabı Yönetici ya da Destek yapın veya bunu geri alın.',
    'See which apps are run by their own team, and open each team.':
      'Hangi uygulamaları kendi ekibinin yürüttüğünü görün ve her ekibi açın.',
    'Only the owner changes who is staff, and staff need a second factor.':
      'Kimin personel olduğunu yalnızca sahip değiştirir ve personelin ikinci doğrulama adımı olmalıdır.',
    'An app’s own staff (KYC’s reviewers, say) don’t need to be 2earl staff: put them in the app’s team instead (Organizations → App teams).':
      'Bir uygulamanın kendi çalışanlarının (örneğin KYC’nin inceleyicileri) 2earl personeli olması gerekmez: onları bunun yerine uygulamanın ekibine ekleyin (Kurumlar → Uygulama ekipleri).',
    'Every company or institution that uses 2earl’s apps, the invitations to set one up, and each app’s team.':
      '2earl uygulamalarını kullanan her şirket ya da kurum, kurum kurma davetleri ve her uygulamanın ekibi.',
    'Invite an organization: its future owner gets an email, signs in, names it and becomes its owner.':
      'Bir kurumu davet edin: gelecekteki sahibi bir e-posta alır, giriş yapar, kuruma ad verir ve sahibi olur.',
    'Turn an app on for an organization once its agreement is in place; suspend or turn it off later.':
      'Sözleşmesi yapıldığında bir kurum için uygulamayı açın; daha sonra askıya alın ya da kapatın.',
    'Suspend an organization (it freezes) or delete it.':
      'Bir kurumu askıya alın (donar) ya da silin.',
    'Make an app’s team: an organization whose members are that app’s staff.':
      'Bir uygulamanın ekibini oluşturun: üyeleri o uygulamanın çalışanları olan bir kurum.',
    'An organization has no rights in an app until the app is turned on for it.':
      'Bir kurumun, uygulama onun için açılana kadar o uygulamada hiçbir hakkı yoktur.',
    'Opening an organization’s page shows in its activity as “2earl staff”, without your name.':
      'Bir kurumun sayfasını açmak, adınız olmadan “2earl personeli” olarak kurumun etkinliğinde görünür.',
    'Switch sign-up between open to everyone and by invitation.':
      'Kaydı herkese açık ile davetle arasında değiştirin.',
    'Invite an address, or withdraw an invitation.':
      'Bir adresi davet edin ya da bir daveti geri çekin.',
    'Withdrawing an invitation doesn’t sign anyone out; suspend the user for that.':
      'Bir daveti geri çekmek kimsenin oturumunu kapatmaz; bunun için kullanıcıyı askıya alın.',
    'The ways people can sign in: Google, a code by email and passkeys, and the next ones.':
      'Kişilerin giriş yapabileceği yollar: Google, e-postayla kod ve geçiş anahtarları ile sıradakiler.',
    'Turn a way of signing in off or on for everyone, without a deploy.':
      'Bir giriş yolunu dağıtım yapmadan herkes için kapatın ya da açın.',
    'See whether a provider’s credentials are in place, and the redirect address to register with it.':
      'Bir sağlayıcının kimlik bilgilerinin yerinde olup olmadığını ve ona kaydedilecek yönlendirme adresini görün.',
    'You can’t turn off the last way in, or one that would leave you, the owner, without a way in.':
      'Son giriş yolunu ya da sizi, sahibi, giriş yolu olmadan bırakacak bir yolu kapatamazsınız.',
    'Company sign-ins (Okta, Entra ID) are set up by each organization; people who type an address at its domain go straight there.':
      'Şirket giriş sistemlerini (Okta, Entra ID) her kurum kendisi kurar; o alan adında bir adres yazan kişiler doğrudan oraya gider.',
    'The apps that use 2earl to sign people in, and what they may ask for.':
      'Kişilerin girişi için 2earl’ü kullanan uygulamalar ve neler isteyebilecekleri.',
    'Mark an app as verified after checking who publishes it, so the consent page says so.':
      'Bir uygulamayı kimin yayımladığını kontrol ettikten sonra doğrulanmış olarak işaretleyin; izin sayfası bunu belirtir.',
    'Register an app that can’t publish its own description, and create credentials for resource servers.':
      'Kendi tanımını yayımlayamayan bir uygulamayı kaydedin ve kaynak sunucuları için kimlik bilgileri oluşturun.',
    'Watch, then enforce, that each 2earl app’s own permissions are asked for only by that app.':
      'Her 2earl uygulamasının kendi izinlerini yalnızca o uygulamanın istemesini önce izleyin, sonra zorunlu kılın.',
    'Enforce the first-party permissions once only strangers are listed in the report.':
      'Raporda yalnızca yabancılar kaldığında birinci taraf izinlerini zorunlu kılın.',
    'Sign-ins, changes to accounts and organizations, and what staff did, for the last 90 days.':
      'Son 90 güne ait girişler, hesaplarda ve kurumlarda yapılan değişiklikler ve personelin yaptıkları.',
    'Filter by kind of event, and open the person or organization an event is about.':
      'Olay türüne göre süzün ve bir olayın ilgili olduğu kişiyi ya da kurumu açın.',
    'Times are in UTC. Addresses are shortened to their network, not kept whole.':
      'Saatler UTC’dir. Adresler tam olarak tutulmaz, ağlarına kısaltılır.',
    Customer: 'Müşteri',
    'An organization that uses at least one of 2earl’s apps.':
      '2earl uygulamalarından en az birini kullanan bir kurum.',
    'An organization whose members are one app’s staff; its owners give them that app’s roles.':
      'Üyeleri bir uygulamanın çalışanları olan kurum; sahipleri onlara o uygulamanın rollerini verir.',
    'Staff role': 'Personel rolü',
    'Owner, Admin or Support: what someone may do in this admin area and, by default, in each app.':
      'Sahip, Yönetici ya da Destek: birinin bu yönetim alanında ve varsayılan olarak her uygulamada neler yapabileceği.',
    'First-party permission': 'Birinci taraf izni',
    'A permission that belongs to one 2earl app, which only that app may ask for.':
      'Bir 2earl uygulamasına ait, yalnızca o uygulamanın isteyebileceği bir izin.',
    'Someone can’t sign in any more.': 'Biri artık giriş yapamıyor.',
    'Find them under Users. If they lost their second factor, reset it; they add a new one at their next sign-in. If they were suspended by mistake, reactivate them.':
      'Kişiyi Kullanıcılar bölümünde bulun. İkinci doğrulama adımını kaybettiyse sıfırlayın; bir sonraki girişinde yenisini ekler. Yanlışlıkla askıya alındıysa yeniden etkinleştirin.',
    'A sign-in looks suspicious.': 'Bir giriş şüpheli görünüyor.',
    'Sign the person out everywhere under Users, then check the security log for what else that account did.':
      'Kullanıcılar bölümünden kişinin her yerdeki oturumunu kapatın, ardından o hesabın başka neler yaptığını güvenlik kaydında kontrol edin.',
    'A new company wants to use KYC or Emanet.':
      'Yeni bir şirket KYC ya da Emanet kullanmak istiyor.',
    'Organizations → Invite an organization with its future owner’s address. Once they’ve set it up and the agreement is signed, open it and turn the app on.':
      'Kurumlar → Bir kurumu davet et ile gelecekteki sahibinin adresini girin. Kurumu kurduktan ve sözleşme imzalandıktan sonra kurumu açın ve uygulamayı açın.',
    'A company wants its people to sign in with Okta or Entra ID.':
      'Bir şirket kişilerinin Okta ya da Entra ID ile giriş yapmasını istiyor.',
    'Its owner verifies the domain and connects the provider on the organization’s Domains &amp; SSO page. From then on their addresses go straight to it.':
      'Sahibi, kurumun Alan adları ve SSO sayfasında alan adını doğrular ve sağlayıcıyı bağlar. Bundan sonra adresleri doğrudan oraya gider.',
    'Someone asks for their data to be deleted.': 'Biri verilerinin silinmesini istiyor.',
    'They can delete their account themselves under Your data. If they can’t sign in, delete it under Users after checking it’s them.':
      'Hesabını Verileriniz bölümünden kendisi silebilir. Giriş yapamıyorsa, kendisi olduğunu doğruladıktan sonra Kullanıcılar bölümünden silin.',
    'The ways people can sign in to 2earl. Turning one off takes effect at once, without a deploy.':
      'Kişilerin 2earl’e giriş yapabileceği yollar. Birini kapatmak dağıtım gerektirmeden hemen etkili olur.',
    'What the sign-in page offers everyone. A provider’s client ID is set in wrangler.jsonc and its secret as a Worker secret; this page shows whether they’re there and never holds them.':
      'Giriş sayfasının herkese sunduğu yollar. Bir sağlayıcının istemci kimliği wrangler.jsonc’de, gizli anahtarı Worker gizli değeri olarak ayarlanır; bu sayfa yalnızca yerinde olup olmadıklarını gösterir, onları asla tutmaz.',
    'Personal and Google Workspace accounts, through Google’s own sign-in page.':
      'Kişisel ve Google Workspace hesapları, Google’ın kendi giriş sayfası üzerinden.',
    'Set (Worker secret)': 'Ayarlı (Worker gizli değeri)',
    'Not set': 'Ayarlı değil',
    'Redirect URI to register at Google': 'Google’a kaydedilecek yönlendirme adresi',
    'You, the owner, would have no way left to sign in. Add another way to your account first.':
      'Siz, sahip olarak, giriş yapacak hiçbir yolunuz kalmazdı. Önce hesabınıza başka bir yol ekleyin.',
    'It’s the last way to sign in that is on.': 'Açık olan son giriş yolu bu.',
    'At least one way to sign in stays on.': 'En az bir giriş yolu açık kalır.',
    'Any address: 2earl emails a six-digit code each time. No password.':
      'Herhangi bir adres: 2earl her seferinde altı haneli bir kod e-postalar. Parola yok.',
    'Its button disappears from the sign-in page and new sign-ins this way stop at once. People already signed in stay signed in.':
      'Düğmesi giriş sayfasından kalkar ve bu yolla yeni girişler hemen durur. Oturumu açık olanların oturumu açık kalır.',
    '<0>{0} account signs in only this way</0> and can’t sign in until it’s back on.':
      '<0>{0} hesap yalnızca bu yolla giriş yapıyor</0> ve bu yol yeniden açılana kadar giriş yapamaz.',
    '<0>{0} accounts sign in only this way</0> and can’t sign in until it’s back on.':
      '<0>{0} hesap yalnızca bu yolla giriş yapıyor</0> ve bu yol yeniden açılana kadar giriş yapamaz.',
    'Its button disappears from the sign-in page and new sign-ins this way stop at once. People already signed in stay signed in. <0>{0} account signs in only this way</0> and can’t sign in until it’s back on.':
      'Düğmesi giriş sayfasından kalkar ve bu yolla yeni girişler hemen durur. Oturumu açık olanların oturumu açık kalır. <0>{0} hesap yalnızca bu yolla giriş yapıyor</0> ve bu yol yeniden açılana kadar giriş yapamaz.',
    'Its button disappears from the sign-in page and new sign-ins this way stop at once. People already signed in stay signed in. <0>{0} accounts sign in only this way</0> and can’t sign in until it’s back on.':
      'Düğmesi giriş sayfasından kalkar ve bu yolla yeni girişler hemen durur. Oturumu açık olanların oturumu açık kalır. <0>{0} hesap yalnızca bu yolla giriş yapıyor</0> ve bu yol yeniden açılana kadar giriş yapamaz.',
    'Fingerprint, face, screen lock or a security key, once someone has added one.':
      'Parmak izi, yüz, ekran kilidi ya da güvenlik anahtarı; kişi bir tane eklediğinde.',
    'Organizations’ own sign-in': 'Kurumların kendi giriş sistemleri',
    'Okta, Microsoft Entra ID and other company sign-ins are connected by each organization on its Domains &amp; SSO page, not here. Whoever types an address at one of its verified domains on the sign-in page is sent straight to it; everyone else gets a code by email.':
      'Okta, Microsoft Entra ID ve diğer şirket giriş sistemlerini her kurum burada değil, kendi Alan adları ve SSO sayfasında bağlar. Giriş sayfasına kurumun doğrulanmış alan adlarından birinde bir adres yazan kişi doğrudan oraya gönderilir; diğer herkes e-postayla kod alır.',
    '1 organization signs in with its own provider': '1 kurum kendi sağlayıcısıyla giriş yapıyor',
    '{0} organizations sign in with their own provider':
      '{0} kurum kendi sağlayıcısıyla giriş yapıyor',
    'Coming next': 'Sırada',
    Coming: 'Yakında',
    Microsoft: 'Microsoft',
    Apple: 'Apple',
    'Personal Microsoft accounts and work accounts from any Entra ID tenant.':
      'Kişisel Microsoft hesapları ve herhangi bir Entra ID kiracısındaki iş hesapları.',
    'Needs an app registration in Microsoft Entra ID (accounts in any organization and personal accounts): its client ID in wrangler.jsonc and its secret as MICROSOFT_CLIENT_SECRET.':
      'Microsoft Entra ID’de bir uygulama kaydı gerekir (herhangi bir kurumdaki hesaplar ve kişisel hesaplar): istemci kimliği wrangler.jsonc’de, gizli anahtarı MICROSOFT_CLIENT_SECRET olarak.',
    'Apple Accounts, including “Hide my email” addresses.':
      '“E-postamı gizle” adresleri dahil Apple hesapları.',
    'Needs an Apple Developer membership: a Services ID, its Team ID and Key ID in wrangler.jsonc, and the .p8 key as APPLE_PRIVATE_KEY.':
      'Apple Developer üyeliği gerekir: bir Services ID ile Team ID ve Key ID wrangler.jsonc’de, .p8 anahtarı APPLE_PRIVATE_KEY olarak.',
    'Sign-in method turned on.': 'Giriş yöntemi açıldı.',
    'Sign-in method turned off. Its button is gone from the sign-in page.':
      'Giriş yöntemi kapatıldı. Düğmesi giriş sayfasından kaldırıldı.',
    'Sign-in method switched': 'Giriş yöntemi değiştirildi',
    'If your organization connected its sign-in to 2earl, enter your work address and we’ll send you there. On the sign-in page, typing a work address does the same.':
      'Kurumunuz giriş sistemini 2earl’e bağladıysa iş adresinizi girin, sizi oraya yönlendirelim. Giriş sayfasına iş adresinizi yazmak da aynısını yapar.',
    'Your organization’s sign-in isn’t working?': 'Kurumunuzun giriş sistemi çalışmıyor mu?',
    'Send me a code by email instead': 'Bunun yerine e-postayla kod gönder',
    'This way of signing in is turned off': 'Bu giriş yolu kapalı',
    '2earl has turned this way of signing in off for now. Choose another one on the sign-in page.':
      '2earl bu giriş yolunu şimdilik kapattı. Giriş sayfasında başka bir yol seçin.',
    'Signing in with a code by email is turned off for now. Choose another way.':
      'E-postayla kodla giriş şimdilik kapalı. Başka bir yol seçin.',
    'None of the ways you can sign in is available right now. Sign in with your organization below, or write to us through the contact form on 2earl.com.':
      'Giriş yapabileceğiniz yolların hiçbiri şu anda kullanılamıyor. Aşağıdan kurumunuzla giriş yapın ya da 2earl.com’daki iletişim formundan bize yazın.',
    'Signing in with a passkey is turned off for now.': 'Geçiş anahtarıyla giriş şimdilik kapalı.',
    'Whether anyone can create a 2earl account, or only the people you invite.':
      'Herkesin mi, yoksa yalnızca davet ettiğiniz kişilerin mi 2earl hesabı oluşturabileceği.',
    'Opening this page is in the security log, with your name.':
      'Bu sayfayı açmanız, adınızla birlikte güvenlik kaydına geçer.',
    '{0} of 10 recovery codes left.': '10 kurtarma kodundan {0} tanesi kaldı.',
    'Unknown device': 'Bilinmeyen cihaz',
    'Last seen {0} UTC': 'Son görülme {0} UTC',
    'Signed in {0}': '{0} tarihinde giriş yaptı',
    'No connected apps.': 'Bağlı uygulama yok.',
    '2earl services': '2earl hizmetleri',
    Team: 'Ekip',
    'Hasn’t signed in to a 2earl service yet.': 'Henüz bir 2earl hizmetine giriş yapmadı.',
    'First signed in {0} UTC': 'İlk giriş {0} UTC',
    'First signed in {0} UTC · Last signed in {1} UTC': 'İlk giriş {0} UTC · Son giriş {1} UTC',
    'Last sign-in is updated at most once a day, when the service gets a new token.':
      'Son giriş en fazla günde bir kez, hizmet yeni bir belirteç aldığında güncellenir.',
    'Added {0} · Last used {1}': '{0} tarihinde eklendi · Son kullanım {1}',
    '{0} · Allowed on {1}': '{0} · {1} tarihinde izin verildi',
    'Allowed {0} times': '{0} kez izin verildi',
    'First allowed {0} · Last allowed {1}': 'İlk izin {0} · Son izin {1}',
    '{0} · First allowed {1} · Last allowed {2}': '{0} · İlk izin {1} · Son izin {2}',
    'Every sign-in to an app records a new approval, so one app can have many: {0} in all.':
      'Bir uygulamaya her girişte yeni bir izin kaydedilir; bu yüzden bir uygulamanın birçok izni olabilir: toplam {0}.',
    'Recent security events': 'Son güvenlik olayları',
    'Account opened by staff': 'Hesap personel tarafından açıldı',
    target: 'hedef',
    'Not in an organization.': 'Bir kurumda değil.',
    'No way to sign in: only single sign-on or a passkey.':
      'Giriş yolu yok: yalnızca çoklu oturum açma ya da geçiş anahtarı.',
    'No second factor.': 'İkinci doğrulama adımı yok.',
    'Signed in nowhere.': 'Hiçbir yerde oturum açık değil.',
    'Nothing in the last 90 days.': 'Son 90 günde bir şey yok.',
    'Last used {0} UTC': 'Son kullanım {0} UTC',
    'Turned on {0}': '{0} tarihinde açıldı',
    'By {0}': 'Açan: {0}',
    'when the organization was created': 'kurum oluşturulurken',
    'by the app’s staff': 'uygulamanın ekibi tarafından',
    'Created on login.2earl.com': 'login.2earl.com üzerinde oluşturuldu',
    'Created from an invitation to set one up': 'Kurum kurma davetiyle oluşturuldu',
    'Created when signing up on {0}': '{0} üzerinde kaydolurken oluşturuldu',
    'Created on {0}’s invitation': '{0} davetiyle oluşturuldu',
    Workspace: 'Çalışma alanı',
    'Switch organization': 'Kurum değiştir',
    'Save name': 'Adı kaydet',
    'Save changes': 'Değişiklikleri kaydet',
    'Send request': 'İstek gönder',
    'Save setting': 'Ayarı kaydet',
    'Save app rule': 'Uygulama kuralını kaydet',
    'After signing in with Google or an email code, you confirm it’s you with something only you have. Someone who gets into your Google account or email still can’t get into 2earl.':
      'Google ya da e-posta koduyla giriş yaptıktan sonra, yalnızca sizde olan bir şeyle kendinizi doğrularsınız. Google hesabınıza ya da e-postanıza giren biri yine de 2earl’e giremez.',
    'Find a member by name, email or role': 'Üyeyi ad, e-posta ya da role göre ara',
    'Find by name, email or role': 'Ad, e-posta ya da role göre ara',
    'No member matches.': 'Eşleşen üye yok.',
    '{0} of {1}': '{1} üyeden {0} tanesi',
    'Delete service account…': 'Hizmet hesabını sil…',
    'Deletes {0}, removes its credentials, and ends its active tokens at once. This can’t be undone.':
      '{0} hesabını siler, kimlik bilgilerini kaldırır ve etkin belirteçlerini hemen sonlandırır. Bu işlem geri alınamaz.',
    'Revoke…': 'İptal et…',
    'Revoke credentials': 'Kimlik bilgilerini iptal et',
    '{0} stops being able to introspect tokens or call the authorization API at once. This can’t be undone.':
      '{0} artık belirteç doğrulayamaz ve yetkilendirme API’sini çağıramaz. Bu işlem geri alınamaz.',
    'Delete app': 'Uygulamayı sil',
    'Removes {0} so it can no longer sign people in. This can’t be undone.':
      '{0} uygulamasını kaldırır; artık kişileri giriş yaptıramaz. Bu işlem geri alınamaz.',
    'This device only': 'Yalnızca bu cihaz',
    'Browsers signed in': 'Oturumu açık tarayıcı',
    'None connected': 'Bağlı uygulama yok',
    'Active app': 'Etkin uygulama',
    'Active apps': 'Etkin uygulama',
    Workspaces: 'Çalışma alanı',
    'Wrong account?': 'Yanlış hesap mı?',
    Required: 'Zorunlu',
    'Verified by 2earl': '2earl tarafından doğrulandı',
    'Before this change': 'Bu değişiklikten önce',
    'Published by <0/>': 'Yayıncı: <0/>',
    'Published by <0>{0}</0>': 'Yayıncı: <0>{0}</0>',
    'Signed in as <0/>': 'Oturum açan: <0/>',
    'Token exchanged (STS)': 'Belirteç takas edildi (STS)',
    'STS delegation policy saved': 'STS devir politikası kaydedildi',
    'STS delegation policy removed': 'STS devir politikası kaldırıldı',
    'Delegation policies (STS)': 'Devir politikaları (STS)',
    'Allow this service account to exchange a user or service token for a short-lived token targeting another 2earl service (on-behalf-of delegation, RFC 8693).':
      'Bu hizmet hesabının bir kullanıcı veya hizmet belirtecini başka bir 2earl hizmetini hedefleyen kısa süreli bir belirteçle takas etmesine izin verin (adına devir, RFC 8693).',
    'No delegation policies yet. This account can only exchange tokens for its own service.':
      'Henüz devir politikası yok. Bu hesap yalnızca kendi hizmeti için belirteç takas edebilir.',
    'Add delegation policy': 'Devir politikası ekle',
    'Max token lifetime (seconds, 60–900)': 'En fazla belirteç ömrü (saniye, 60–900)',
    'Require second-factor sign-in (AAL2)': 'İkinci doğrulama adımıyla girişi zorunlu tut (AAL2)',
    'Save policy': 'Politikayı kaydet',
    'Requires second factor': 'İkinci doğrulama adımı gerektirir',
    'Pick scopes from one target service.': 'Tek bir hedef hizmetten kapsamlar seçin.',
    'Too many delegation policies for this service account.':
      'Bu hizmet hesabı için çok fazla devir politikası var.',
    'Max token lifetime must be between 60 and 900 seconds.':
      'En fazla belirteç ömrü 60 ile 900 saniye arasında olmalıdır.',
    'Pick at least one valid scope for a target service.':
      'Hedef hizmet için en az bir geçerli kapsam seçin.',
    'Delegation policy saved.': 'Devir politikası kaydedildi.',
    'Policy not found.': 'Politika bulunamadı.',
    'Delegation policy removed.': 'Devir politikası kaldırıldı.',
    'OAuth token revoked': 'OAuth belirteci iptal edildi',
    'OAuth client dynamically registered': 'OAuth istemcisi dinamik olarak kaydedildi',
    'OIDC back-channel logout sent': 'OIDC arka kanal çıkışı gönderildi',
    'SAML service provider added': 'SAML hizmet sağlayıcısı eklendi',
    'SAML service provider removed': 'SAML hizmet sağlayıcısı kaldırıldı',
    'SAML assertion issued': 'SAML beyanı verildi',
    'Back-channel logout URI (optional, https or http://localhost)':
      'Arka kanal çıkış URI’si (isteğe bağlı, https veya http://localhost)',
    'SAML 2.0 Service Providers': 'SAML 2.0 Hizmet Sağlayıcıları',
    'Third-party SAML 2.0 apps that sign in through 2earl as their Identity Provider. IdP metadata is published at <0><1/></0>.':
      'Kimlik Sağlayıcısı olarak 2earl üzerinden giriş yapan üçüncü taraf SAML 2.0 uygulamaları. IdP meta verileri <0><1/></0> adresinde yayımlanır.',
    'e.g. Acme Dashboard': 'Örn. Acme Paneli',
    'No SAML service providers.': 'SAML hizmet sağlayıcısı yok.',
    'Entity ID <0>{0}</0>': 'Varlık kimliği <0>{0}</0>',
    'ACS <0>{0}</0>': 'ACS <0>{0}</0>',
    Disable: 'Devre dışı bırak',
    Enable: 'Etkinleştir',
    'Removes {0} so it can no longer use SAML SSO here.':
      '{0} kaldırılır ve artık burada SAML SSO kullanamaz.',
    'Delete service provider': 'Hizmet sağlayıcısını sil',
    'Add SAML service provider': 'SAML hizmet sağlayıcısı ekle',
    'ACS URL (https, or http on localhost)': 'ACS URL’si (https veya localhost üzerinde http)',
    'Back-channel logout URI must be https, or http on localhost.':
      'Arka kanal çıkış URI’si https veya localhost üzerinde http olmalıdır.',
    'A SAML service provider with that Entity ID already exists.':
      'Bu Varlık Kimliğine sahip bir SAML hizmet sağlayıcısı zaten var.',
    'Too many SAML service providers.': 'Çok fazla SAML hizmet sağlayıcısı var.',
    'ACS URL must be https, or http on localhost.':
      'ACS URL’si https veya localhost üzerinde http olmalıdır.',
    'Enter a valid name and Entity ID.': 'Geçerli bir ad ve Varlık Kimliği girin.',
    'SAML service provider enabled.': 'SAML hizmet sağlayıcısı etkinleştirildi.',
    'SAML service provider disabled.': 'SAML hizmet sağlayıcısı devre dışı bırakıldı.',
    'SAML service provider deleted.': 'SAML hizmet sağlayıcısı silindi.',
    'IAM policy created': 'IAM politikası oluşturuldu',
    'IAM policy deleted': 'IAM politikası silindi',
    'IAM policy attached': 'IAM politikası eklendi',
    'IAM policy detached': 'IAM politikası ayrıldı',
    'IAM policies': 'IAM politikaları',
    'IAM policies · {0}': 'IAM politikaları · {0}',
    'Explicit Allow and Deny statements with wildcard actions, resource patterns, permission boundaries, and time-bound attachments. Explicit Deny always wins.':
      'Joker karakterli eylemler, kaynak kalıpları, izin sınırları ve süreli eklemeler içeren açık İzin Ver ve Reddet ifadeleri. Açık Reddet her zaman önceliklidir.',
    'No IAM policies yet.': 'Henüz IAM politikası yok.',
    'Create IAM policy': 'IAM politikası oluştur',
    'Policy name': 'Politika adı',
    'Deny KYC deletion': 'KYC silmeyi reddet',
    Effect: 'Etki',
    'Actions (one per line, supports *)': 'Eylemler (her satıra bir tane, * desteklenir)',
    'Resources (one per line, * for all)': 'Kaynaklar (her satıra bir tane, tümü için *)',
    'Require recent second factor (AAL2)': 'Yakın zamanlı ikinci doğrulama adımı iste (AAL2)',
    'Attachments and permission boundaries': 'Eklemeler ve izin sınırları',
    'No policy attachments yet.': 'Henüz politika eklemesi yok.',
    'Attach policy': 'Politika ekle',
    Policy: 'Politika',
    'Principal (user, group, or service account)': 'Asıl (kullanıcı, grup veya hizmet hesabı)',
    'Attach as permission boundary (caps maximum access)':
      'İzin sınırı olarak ekle (azami erişimi sınırlar)',
    'Expires in minutes (optional, for temporary access)':
      'Dakika cinsinden süre sonu (isteğe bağlı, geçici erişim için)',
    Boundary: 'Sınır',
    Detach: 'Ayır',
    'Policy simulator': 'Politika simülatörü',
    'Test whether a user or service account is allowed to perform an action right now.':
      'Bir kullanıcının veya hizmet hesabının şu anda bir eylemi gerçekleştirip gerçekleştiremeyeceğini test edin.',
    Principal: 'Asıl',
    Action: 'Eylem',
    'Resource type (optional)': 'Kaynak türü (isteğe bağlı)',
    'Resource ID (optional)': 'Kaynak kimliği (isteğe bağlı)',
    'Simulate access': 'Erişimi simüle et',
    'IAM policy created.': 'IAM politikası oluşturuldu.',
    'IAM policy deleted.': 'IAM politikası silindi.',
    'IAM policy attached.': 'IAM politikası eklendi.',
    'IAM policy detached.': 'IAM politikası ayrıldı.',
    'xxxx-xxxx': 'xxxx-xxxx',
    '000 000': '000 000',
    'Clients & IdP': 'İstemciler ve IdP',
    'Clients &amp; IdP': 'İstemciler ve IdP',
    'Quick actions': 'Hızlı işlemler',
    'Find user': 'Kullanıcı bul',
    'Invite organization': 'Kurum davet et',
    'Manage services': 'Hizmetleri yönet',
    'Register or configure services': 'Hizmetleri kaydet veya yapılandır',
    'Find by organization name, ID, or domain': 'Kurum adı, kimliği veya alan adına göre bul',
    'Find by name, ID, or domain': 'Ad, kimlik veya alan adına göre bul',
    'Filter organizations': 'Kurumları filtrele',
    'No apps yet': 'Henüz uygulama yok',
    'No organization matches this filter.': 'Bu filtreyle eşleşen kurum yok.',
    'Jump to section': 'Bölüme atla',
    'Registered clients': 'Kayıtlı istemciler',
    'SAML IdP': 'SAML IdP',
    'Scope policy': 'Kapsam politikası',
    'Edit service': 'Hizmeti düzenle',
    'Delete service': 'Hizmeti sil',
    'How 2earl works': '2earl nasıl çalışır?',
    'Register a service, or change one, without a deploy.':
      'Dağıtım yapmadan bir hizmet kaydedin ya da değiştirin.',
    'Disable a service for everyone at once, and enable it again with what organizations set up.':
      'Bir hizmeti herkes için aynı anda devre dışı bırakın ve kurumların kurduklarıyla birlikte yeniden etkinleştirin.',
    'Delete a service nothing depends on.': 'Hiçbir şeyin bağlı olmadığı bir hizmeti silin.',
    'A service is used by an organization only once you turn it on for that organization, on the organization’s page. Until then the organization doesn’t see it.':
      'Bir hizmeti bir kurum, ancak siz o kurum için kurumun sayfasında açtıktan sonra kullanır. O zamana kadar kurum hizmeti görmez.',
    'A permission means nothing until the app’s own code checks it: change permissions and roles together with the app.':
      'Bir izin, uygulamanın kendi kodu onu denetleyene kadar hiçbir anlam taşımaz: izinleri ve rolleri uygulamayla birlikte değiştirin.',
    'The catalog of 2earl’s services: each one’s address, scopes, permissions and roles. Nothing about a service is written in login’s code.':
      '2earl hizmetlerinin kataloğu: her birinin adresi, kapsamları, izinleri ve rolleri. Bir hizmetle ilgili hiçbir şey login’in kodunda yazılı değildir.',
    'Limits and lifetimes for all of 2earl: sessions, second factor, organizations, machine access, roles.':
      'Tüm 2earl için sınırlar ve süreler: oturumlar, ikinci faktör, kurumlar, makine erişimi, roller.',
    'Change a value within its bounds; it counts from the next request.':
      'Bir değeri sınırları içinde değiştirin; bir sonraki istekten itibaren geçerli olur.',
    'Put a group back to its defaults.': 'Bir grubu varsayılanlarına döndürün.',
    'Lowering a limit takes nothing away: what exists stays, and nothing new is added above the limit.':
      'Bir sınırı düşürmek hiçbir şeyi kaldırmaz: var olan kalır, sınırın üzerinde yeni bir şey eklenmez.',
    'Every change is in the security log, with the value before and after.':
      'Her değişiklik, önceki ve sonraki değerle birlikte güvenlik kaydındadır.',
    'Limits and lifetimes for all of 2earl. A change counts from the next request; no deploy.':
      'Tüm 2earl için sınırlar ve süreler. Değişiklik bir sonraki istekten itibaren geçerlidir; dağıtım gerekmez.',
    'Sign-in and sessions': 'Giriş ve oturumlar',
    'How long people stay signed in, and how sign-in codes by email behave.':
      'Kişilerin ne kadar süre oturumda kaldığı ve e-postayla gelen giriş kodlarının nasıl davrandığı.',
    'A session ends after this long without activity':
      'Bir oturum, bu kadar süre etkinlik olmayınca sona erer',
    'A session ends this long after sign-in, whatever the activity':
      'Bir oturum, etkinlik ne olursa olsun girişten bu kadar süre sonra sona erer',
    'A sign-in code sent by email works for':
      'E-postayla gönderilen giriş kodunun geçerlilik süresi',
    'Wrong tries before a sign-in code stops working':
      'Giriş kodu geçersiz olmadan önceki yanlış deneme sayısı',
    'The admin area always needs a second factor, and people who set one up are always asked for it; neither can be switched off here.':
      'Yönetim alanı her zaman ikinci faktör ister ve ikinci faktör kurmuş kişilere her zaman sorulur; ikisi de buradan kapatılamaz.',
    'Everyone must set up a second factor before using their account':
      'Herkes hesabını kullanmadan önce ikinci faktör kurmalıdır',
    'Wrong second-factor tries before the account is locked':
      'Hesap kilitlenmeden önceki yanlış ikinci faktör denemesi sayısı',
    'How long that lock lasts': 'Bu kilidin süresi',
    'Changes in the admin area need a second factor confirmed within':
      'Yönetim alanındaki değişiklikler için ikinci faktörün şu süre içinde doğrulanmış olması gerekir',
    'Changes to service accounts from an app need a second factor confirmed within':
      'Bir uygulamadan hizmet hesaplarında yapılan değişiklikler için ikinci faktörün şu süre içinde doğrulanmış olması gerekir',
    'Limits for every organization: members, invitations and domains.':
      'Her kurum için sınırlar: üyeler, davetler ve alan adları.',
    'Organizations one account may belong to': 'Bir hesabın üye olabileceği kurum sayısı',
    'Members in one organization': 'Bir kurumdaki üye sayısı',
    'Invitations an organization may have open at once':
      'Bir kurumun aynı anda açık tutabileceği davet sayısı',
    'Invitations an organization may send in a day':
      'Bir kurumun bir günde gönderebileceği davet sayısı',
    'An invitation to an organization works for': 'Kuruma davetin geçerlilik süresi',
    'An invitation to set up a new organization works for':
      'Yeni kurum kurma davetinin geçerlilik süresi',
    'Invitations to set up an organization that may be open at once':
      'Aynı anda açık olabilecek kurum kurma daveti sayısı',
    'Domains one organization may register': 'Bir kurumun kaydedebileceği alan adı sayısı',
    'Organizations one account may create by signing up at an app, in a day':
      'Bir hesabın bir uygulamaya kaydolarak bir günde oluşturabileceği kurum sayısı',
    'Apps on an organization’s list of allowed apps':
      'Bir kurumun izin verilen uygulamalar listesindeki uygulama sayısı',
    'Machine access': 'Makine erişimi',
    'How many service accounts, credentials, keys and connected apps an organization may have.':
      'Bir kurumun kaç hizmet hesabı, kimlik bilgisi, anahtar ve bağlı uygulaması olabileceği.',
    'Service accounts in one organization': 'Bir kurumdaki hizmet hesabı sayısı',
    'Credentials on one service account': 'Bir hizmet hesabındaki kimlik bilgisi sayısı',
    'Token-exchange policies on one service account':
      'Bir hizmet hesabındaki belirteç değişimi politikası sayısı',
    'Keys for the organization’s own API': 'Kurumun kendi API’si için anahtar sayısı',
    'Directory sync (SCIM) tokens in one organization':
      'Bir kurumdaki dizin eşitleme (SCIM) belirteci sayısı',
    'Apps an organization signs in to with 2earl as SAML provider':
      'Bir kurumun SAML sağlayıcısı olarak 2earl ile giriş yaptığı uygulama sayısı',
    'Roles and access': 'Roller ve erişim',
    'Limits for custom roles, role assignments, policies and temporary access.':
      'Özel roller, rol atamaları, politikalar ve geçici erişim için sınırlar.',
    'Custom roles in one organization': 'Bir kurumdaki özel rol sayısı',
    'Role assignments in one organization': 'Bir kurumdaki rol ataması sayısı',
    'Policies in one organization': 'Bir kurumdaki politika sayısı',
    'Longest access someone may ask for': 'Bir kişinin isteyebileceği en uzun erişim',
    'Longest support access an owner may give 2earl staff':
      'Bir sahibin 2earl personeline verebileceği en uzun destek erişimi',
    'Access requests one person may have open at once':
      'Bir kişinin aynı anda açık tutabileceği erişim isteği sayısı',
    'Default {0}, from {1} to {2}.': 'Varsayılan {0}, {1} ile {2} arası.',
    'In minutes. Default {0}, from {1} to {2}.':
      'Dakika olarak. Varsayılan {0}, {1} ile {2} arası.',
    'In hours. Default {0}, from {1} to {2}.': 'Saat olarak. Varsayılan {0}, {1} ile {2} arası.',
    'In days. Default {0}, from {1} to {2}.': 'Gün olarak. Varsayılan {0}, {1} ile {2} arası.',
    'Back to defaults': 'Varsayılanlara dön',
    Changed: 'Değiştirildi',
    'Settings saved.': 'Ayarlar kaydedildi.',
    'Nothing changed.': 'Hiçbir şey değişmedi.',
    'Back to the defaults.': 'Varsayılanlara dönüldü.',
    '“{0}” must be a whole number from {1} to {2}. Nothing was saved.':
      '“{0}” {1} ile {2} arasında bir tam sayı olmalıdır. Hiçbir şey kaydedilmedi.',
    'Setting changed': 'Ayar değiştirildi',
    // Known browsers (DESIGN §4.50).
    'Browsers you signed in from <0>{0}</0>': 'Giriş yaptığınız tarayıcılar <0>{0}</0>',
    'We email you when a new one signs in.':
      'Yeni bir tarayıcı giriş yaptığında size e-posta göndeririz.',
    'Forget all': 'Hepsini unut',
    'This browser': 'Bu tarayıcı',
    Forget: 'Unut',
    'A browser': 'Bir tarayıcı',
    'Skips the second factor': 'İkinci faktörü atlar',
    'Last signed in {0} · first {1}': 'Son giriş {0} · ilk {1}',
    'Last signed in {0} · first {1} · remembered until {2}':
      'Son giriş {0} · ilk {1} · {2} tarihine kadar hatırlanıyor',
    'Forgotten. A new sign-in from there is emailed to you again.':
      'Unutuldu. Oradan yapılacak yeni bir giriş size yeniden e-postayla bildirilir.',
    'Email people when their account signs in from a browser it hasn’t used before':
      'Hesapları daha önce kullanmadığı bir tarayıcıdan giriş yaptığında kişilere e-posta gönder',
    'People may have a browser remembered for the second factor for (0: never)':
      'Kişiler bir tarayıcıyı ikinci faktör için şu süre hatırlatabilir (0: hiçbir zaman)',
    'Don’t ask again in this browser for {0} days': 'Bu tarayıcıda {0} gün boyunca yeniden sorma',
    'New sign-in to your 2earl account': '2earl hesabınıza yeni giriş',
    'From a browser your account hasn’t used before.':
      'Hesabınızın daha önce kullanmadığı bir tarayıcıdan.',
    'A new browser signed in': 'Yeni bir tarayıcı giriş yaptı',
    'Your 2earl account just signed in from a browser it hasn’t used before.':
      '2earl hesabınız az önce daha önce kullanmadığı bir tarayıcıdan giriş yaptı.',
    'If it was you, there is nothing to do. If not, open your account’s Security page, sign out everywhere and change how you sign in.':
      'Siz yaptıysanız yapmanız gereken bir şey yok. Değilse hesabınızın Güvenlik sayfasını açın, her yerden çıkış yapın ve giriş yönteminizi değiştirin.',
    'Browser remembered for the second factor': 'Tarayıcı ikinci faktör için hatırlandı',
    'Browsers forgotten': 'Tarayıcılar unutuldu',
    // Platform API (DESIGN §4.49).
    'Platform API': 'Platform API’si',
    'Keys for scripts that do what staff do here. A key acts with its role, never on the owner or staff, and never changes settings or staff.':
      'Personelin burada yaptıklarını yapan betikler için anahtarlar. Bir anahtar kendi rolüyle davranır; sahip ya da personel üzerinde hiçbir zaman işlem yapmaz, ayarları ya da personeli hiçbir zaman değiştirmez.',
    'New key': 'Yeni anahtar',
    'e.g. Support desk sync': 'ör. Destek masası eşitlemesi',
    'Support: read, and sign people out': 'Destek: okur ve kişilerin oturumunu kapatır',
    'Admin: users, organizations, sign-up, apps':
      'Yönetici: kullanıcılar, kurumlar, kayıt, uygulamalar',
    'Days until it expires': 'Süresi dolana kadar gün',
    Never: 'Hiçbir zaman',
    'Make key': 'Anahtar oluştur',
    Keys: 'Anahtarlar',
    'No keys.': 'Anahtar yok.',
    'Key made.': 'Anahtar oluşturuldu.',
    'Key revoked.': 'Anahtar iptal edildi.',
    'Copy the key now: it isn’t shown again.': 'Anahtarı şimdi kopyalayın: bir daha gösterilmez.',
    'There are already ten keys. Revoke one first.':
      'Zaten on anahtar var. Önce birini iptal edin.',
    'Doesn’t expire': 'Süresi dolmaz',
    'Base URL <0/>, with <1/> and the key. The reference is at <2>/docs/api</2>, the OpenAPI document at <3>/docs/openapi.json</3>.':
      'Temel URL <0/>; <1/> ve anahtarla. Başvuru <2>/docs/api</2> adresinde, OpenAPI belgesi <3>/docs/openapi.json</3> adresinde.',
    'Platform API key made': 'Platform API anahtarı oluşturuldu',
    'Platform API key revoked': 'Platform API anahtarı iptal edildi',
    // Configurable for other companies (DESIGN §4.48).
    'People directory (the <0>Directory</0> entrypoint)':
      'Kişi dizini (<0>Directory</0> giriş noktası)',
    'Find an account by its verified address': 'Bir hesabı doğrulanmış adresiyle bul',
    'Read accounts’ address and name by ID': 'Hesapların adresini ve adını kimlikle oku',
    'Search people by address or name': 'Kişileri adrese ya da ada göre ara',
    'Search customer organizations': 'Müşteri kurumlarını ara',
    // Temporary users (DESIGN §4.47).
    'Temporary users': 'Geçici kullanıcılar',
    'Temporary user': 'Geçici kullanıcı',
    'Accounts for an app directory’s reviewers, a demo or a pilot: a generated address and password, deleted with their data when they expire.':
      'Bir uygulama dizininin inceleyicileri, bir demo ya da bir pilot için hesaplar: üretilmiş bir adres ve parola, süreleri dolunca verileriyle birlikte silinir.',
    'Temporary user made.': 'Geçici kullanıcı oluşturuldu.',
    'Temporary user deleted.': 'Geçici kullanıcı silindi.',
    'Expiry moved.': 'Bitiş tarihi değiştirildi.',
    'Copy these now: the password isn’t shown again. Nothing is emailed: the address has no mailbox.':
      'Bunları şimdi kopyalayın: parola bir daha gösterilmez. E-posta gönderilmez: adresin posta kutusu yoktur.',
    'Sign in at <0/>. Expires {0} UTC.': '<0/> adresinden giriş yapılır. Bitiş: {0} UTC.',
    'Address <0>{0}</0>': 'Adres <0>{0}</0>',
    'Password <0>{0}</0>': 'Parola <0>{0}</0>',
    Address: 'Adres',
    Copy: 'Kopyala',
    Total: 'Toplam',
    'Organization ID': 'Kurum kimliği',
    'Owners and admins': 'Sahipler ve yöneticiler',
    'Waiting to join': 'Katılmayı bekleyenler',
    'Company setup': 'Şirket kurulumu',
    'Your role': 'Rolünüz',
    'Filter by role': 'Role göre filtrele',
    'Remove…': 'Çıkar…',
    'Remove from organization': 'Kurumdan çıkar',
    'Deactivate…': 'Devre dışı bırak…',
    'Deactivate account': 'Hesabı devre dışı bırak',
    'Delete role': 'Rolü sil',
    'One or more actions aren’t available in this organization.':
      'Bir veya daha fazla işlem bu kurumda kullanılamaz.',
    'That action isn’t available in this organization.': 'Bu işlem bu kurumda kullanılamaz.',
    'Choose a valid principal in this organization.': 'Bu kurumdan geçerli bir hesap seçin.',
    'Created login account': 'Giriş hesabı oluşturuldu',
    'New login account created.': 'Yeni giriş hesabı oluşturuldu.',
    'Copy these details now: the password isn’t shown again.':
      'Bu bilgileri şimdi kopyalayın: parola tekrar gösterilmez.',
    'Login address:': 'Giriş adresi:',
    'Password:': 'Parola:',
    'They will be asked to choose a new password on their first sign-in.':
      'İlk girişlerinde yeni bir parola seçmeleri istenecek.',
    'Create a login account (@{0})': 'Giriş hesabı oluştur (@{0})',
    'Create a managed account with a login-only':
      'Yalnızca giriş için kullanılan yönetilen bir hesap oluşturun:',
    'address and an auto-generated password. No custom domain or SSO is needed. If you enter a real email address below, 2earl emails the password there; otherwise the password is shown to you once to share directly.':
      'adresi ve otomatik oluşturulan parola ile. Özel alan adı veya SSO gerekmez. Aşağıya gerçek bir e-posta adresi girerseniz 2earl parolayı oraya gönderir; boş bırakırsanız parola paylaşmanız için burada bir kez gösterilir.',
    'Used only to sign in (does not receive email).':
      'Yalnızca giriş yapmak için kullanılır (e-posta almaz).',
    'Full name': 'Ad soyad',
    'Send password to email': 'Parolayı şu e-postaya gönder',
    'Leave blank to copy the generated password here once.':
      'Oluşturulan parolayı burada bir kez kopyalamak için boş bırakın.',
    'Ask them to choose a new password on first sign-in':
      'İlk girişte yeni parola belirlemelerini iste',
    'Create login account': 'Giriş hesabı oluştur',
    'Download CSV template': 'CSV şablonunu indir',
    'Add up to 100 people at once: one per line with an email address and an optional role (':
      'Tek seferde en fazla 100 kişi ekleyin: her satıra bir e-posta adresi ve isteğe bağlı rol (',
    'Paste email list': 'E-posta listesini yapıştırın',
    'Or upload a CSV / TXT file': 'Veya bir CSV / TXT dosyası yükleyin',
    'Columns:': 'Sütunlar:',
    'UTF-8 text or CSV, up to 100 rows per batch.':
      'UTF-8 metin veya CSV, tek seferde en fazla 100 satır.',
    'Default when omitted': 'Belirtilmediğinde varsayılan',
    'Organization access': 'Kurum yetkisi',
    'Active · Read-only': 'Aktif · Salt okunur',
    'Share this ticket ID with 2earl support. They can inspect read-only data or spin up a temporary support user if needed.':
      'Bu talep kimliğini 2earl desteğiyle paylaşın. Gerekirse salt okunur verileri inceleyebilir veya geçici destek kullanıcısı oluşturabilirler.',
    'No active support ticket. 2earl support staff cannot view your organization’s app data right now.':
      'Aktif destek talebi yok. 2earl destek personeli şu anda kurumunuzun uygulama verilerini göremez.',
    '2earl support staff do not automatically have access to your organization’s app data. When you need troubleshooting help, an owner can open a time-limited, read-only support ticket below. Every view is logged in Activity, and you can end access at any time.':
      '2earl destek personeli kurumunuzun uygulama verilerine otomatik olarak erişemez. Sorun giderme yardımına ihtiyacınız olduğunda bir sahip aşağıdan süreli ve salt okunur bir destek talebi açabilir. Her görüntüleme Etkinlik kaydına işlenir ve erişimi istediğiniz zaman sonlandırabilirsiniz.',
    'Open a support access ticket': 'Destek erişim talebi aç',
    Duration: 'Süre',
    '4 hours': '4 saat',
    '12 hours': '12 saat',
    '24 hours': '24 saat',
    '48 hours': '48 saat',
    '72 hours': '72 saat',
    'What should 2earl help with?': '2earl ne konuda yardımcı olmalı?',
    'e.g. Check why bulk CSV import failed':
      'ör. Toplu CSV aktarımının neden başarısız olduğunu incele',
    'Open support ticket': 'Destek talebi aç',
    'Only an organization owner can open a support access ticket for 2earl staff.':
      '2earl personeli için destek erişim talebini yalnızca bir kurum sahibi açabilir.',
    'Sign-in & MFA': 'Giriş ve ikinci doğrulama',
    'Organization & members': 'Kurum ve üyeler',
    'Roles & access': 'Roller ve erişim',
    'Directory & SSO': 'Dizin ve SSO',
    'Service accounts & API keys': 'Hizmet hesapları ve API anahtarları',
    'New events are sent within a minute to a public HTTPS endpoint of yours that accepts JSON (Splunk HEC, Datadog, Microsoft Sentinel, or your own webhook), in signed batches of up to 500. Failed deliveries are retried with exponential backoff until accepted.':
      'Yeni olaylar bir dakika içinde JSON kabul eden herkese açık bir HTTPS uç noktanıza (Splunk HEC, Datadog, Microsoft Sentinel veya kendi webhook’unuz) en fazla 500’lük imzalı gruplar halinde gönderilir. Başarısız gönderimler kabul edilene kadar artan aralıklarla yeniden denenir.',
    'Signing headers': 'İmza başlıkları',
    'Auth header': 'Kimlik doğrulama başlığı',
    Configured: 'Yapılandırıldı',
    'Endpoint URL (public HTTPS only)': 'Uç nokta URL’si (yalnızca herkese açık HTTPS)',
    'Event categories (leave all unchecked to stream everything)':
      'Olay kategorileri (tümünü aktarmak için tümünü boş bırakın)',
    'Custom authentication header (optional, for Splunk / Datadog / API key)':
      'Özel kimlik doğrulama başlığı (isteğe bağlı, Splunk / Datadog / API anahtarı için)',
    'Header name': 'Başlık adı',
    'Header value (encrypted at rest)': 'Başlık değeri (şifrelenerek saklanır)',
    'Leave blank to keep existing value': 'Mevcut değeri korumak için boş bırakın',
    'Remove saved authentication header': 'Kayıtlı kimlik doğrulama başlığını kaldır',
    'Save stream': 'Akışı kaydet',
    'Rotate signing secret': 'İmza gizli anahtarını yenile',
    'Email and password (including @2earl.com login accounts)':
      'E-posta ve parola (@2earl.com giriş hesapları dahil)',
    'You can configure these rules right away — no domain or SSO is required. They apply automatically to every @2earl.com login account you create and any managed domain you add later.':
      'Bu kuralları hemen yapılandırabilirsiniz — özel alan adı veya SSO gerekmez. Oluşturduğunuz her @2earl.com giriş hesabına ve daha sonra ekleyeceğiniz yönetilen alan adlarına otomatik olarak uygulanır.',
    'Applies automatically to managed-domain accounts and any @2earl.com login accounts you create.':
      'Yönetilen alan adı hesaplarına ve oluşturduğunuz tüm @2earl.com giriş hesaplarına otomatik olarak uygulanır.',
    'Set sign-in, second-factor, session, and network rules for the accounts your organization manages. Owners keep every sign-in method and network so you can’t lock yourself out; second-factor rules and session length apply to owners too.':
      'Kurumunuzun yönettiği hesaplar için giriş, ikinci doğrulama, oturum ve ağ kurallarını belirleyin. Sahipler kendilerini kilitlememek için tüm giriş yöntemlerini ve ağları korur; ikinci doğrulama ve oturum süresi kuralları sahiplere de uygulanır.',
    'Single sign-on is always allowed while it’s on. Keep “Email and password” checked if you use @2earl.com login accounts.':
      'Tek oturum açma açıkken her zaman izin verilir. @2earl.com giriş hesapları kullanıyorsanız “E-posta ve parola” seçeneğini işaretli tutun.',
    'Authentication method': 'Kimlik doğrulama yöntemi',
    Recommended: 'Önerilen',
    'Your server signs a short JWT with its private key; 2earl stores only the public key (PEM, cert, or JWK).':
      'Sunucunuz özel anahtarıyla kısa bir JWT imzalar; 2earl yalnızca genel anahtarı saklar (PEM, sertifika veya JWK).',
    '2earl fetches your public keys from your HTTPS URL so you can rotate keys automatically.':
      '2earl genel anahtarlarınızı HTTPS adresinizden okur; böylece anahtarları otomatik olarak yenileyebilirsiniz.',
    'Federated identity (OIDC)': 'Birleşik kimlik (OIDC)',
    'Secretless token exchange for GitHub Actions, GitLab CI, Google Cloud, or Kubernetes.':
      'GitHub Actions, GitLab CI, Google Cloud veya Kubernetes için gizli anahtarsız belirteç değişimi.',
    'Shown once. Simplest to start with, though a key or federated identity is safer.':
      'Yalnızca bir kez gösterilir. Başlamak için en basit yöntemdir, ancak anahtar veya birleşik kimlik daha güvenlidir.',
    'Machine identities for your backends and pipelines calling 2earl APIs. Tokens are issued at':
      '2earl API’lerini çağıran sunucu ve boru hatlarınız için makine kimlikleri. Belirteçler şu adresten verilir:',
    '(15-minute lifetime) using a key, OIDC federation, or a client secret. Add a new credential before removing an old one to rotate with zero downtime.':
      '(15 dakika geçerli) anahtar, OIDC federasyonu veya gizli anahtar ile. Kesintisiz yenileme için eskisini kaldırmadan önce yeni bir kimlik bilgisi ekleyin.',
    '1. Name and permissions': '1. Ad ve izinler',
    '2. Authentication method': '2. Kimlik doğrulama yöntemi',
    '3. Network restrictions (optional)': '3. Ağ kısıtlamaları (isteğe bağlı)',
    'Client ID:': 'İstemci kimliği:',
    'Secret:': 'Gizli anahtar:',
    'Enter a public https URL (private or local addresses aren’t allowed).':
      'Herkese açık bir https URL’si girin (özel veya yerel adreslere izin verilmez).',
    'Enter a valid HTTP header name (for example Authorization or X-API-Key).':
      'Geçerli bir HTTP başlık adı girin (ör. Authorization veya X-API-Key).',
    'Enter the header value (token or API key).':
      'Başlık değerini (belirteç veya API anahtarı) girin.',
    'Enter a valid email address to send the password to, or leave it blank.':
      'Parolanın gönderileceği geçerli bir e-posta adresi girin veya boş bırakın.',
    'Enter 3 to 50 lowercase letters, numbers, dots, hyphens or underscores for the username.':
      'Kullanıcı adı için 3 ila 50 adet küçük harf, rakam, nokta, tire veya alt çizgi girin.',
    'That username is reserved. Choose another one.':
      'Bu kullanıcı adı ayrılmış. Başka bir ad seçin.',
    'That login address is already in use. Choose another username.':
      'Bu giriş adresi zaten kullanılıyor. Başka bir kullanıcı adı seçin.',
    'Choose member, auditor or admin.': 'Üye, denetçi veya yönetici seçin.',
    'Members: invite people one by one or in bulk (paste a list or upload a CSV using the template), create managed @2earl.com login accounts with auto-generated passwords (emailed to a real address or copied once), change roles, or remove members.':
      'Üyeler: kişileri tek tek veya toplu olarak davet edin (liste yapıştırın veya şablonla CSV yükleyin), otomatik parolalı yönetilen @2earl.com giriş hesapları oluşturun (gerçek e-postaya gönderin veya bir kez kopyalayın), rolleri değiştirin veya üyeleri çıkarın.',
    'Activity: see what changed in the organization, download CSV/JSON exports, or stream signed events to your SIEM with optional custom authentication headers and event category filters.':
      'Etkinlik: kurumda nelerin değiştiğini görün, CSV/JSON dışa aktarın veya isteğe bağlı özel kimlik doğrulama başlığı ve olay filtresiyle imzalı olayları SIEM sisteminize aktarın.',
    'Roles in apps: give people, groups, or service accounts roles in enrolled apps, open time-limited read-only support tickets for 2earl staff, and run access reviews.':
      'Uygulamalardaki roller: kişilere, gruplara veya hizmet hesaplarına etkin uygulamalarda rol verin, 2earl personeli için süreli salt okunur destek talebi açın ve erişim incelemeleri yapın.',
    'IAM policies: define org-scoped explicit Allow/Deny statements, permission boundaries, and simulate effective access for your organization’s users and service accounts.':
      'IAM politikaları: kurum kapsamlı açık İzin Ver/Reddet kuralları ve izin sınırları tanımlayın, kurumunuzun kullanıcı ve hizmet hesapları için erişimi simüle edin.',
    'Domains & SSO: verify your domain, connect SAML/OIDC single sign-on and SCIM directory sync, and configure Security rules (MFA, passkeys, allowed sign-in methods, session length, and IP ranges) — Security rules work right away even without a custom domain or SSO.':
      'Alan adları ve SSO: alan adınızı doğrulayın, SAML/OIDC tek oturum açma ve SCIM dizin eşitleme bağlayın, Güvenlik kurallarını (ikinci doğrulama, geçiş anahtarları, giriş yöntemleri, oturum süresi ve IP aralıkları) yapılandırın — Güvenlik kuralları özel alan adı veya SSO olmadan da hemen çalışır.',
    'Settings: rename the organization, create API keys and service accounts (public key, JWKS URL, federated OIDC, or secret), leave or delete it.':
      'Ayarlar: kurumu yeniden adlandırın, API anahtarları ve hizmet hesapları oluşturun (genel anahtar, JWKS URL’si, birleşik OIDC veya gizli anahtar), kurumdan ayrılın veya silin.',
    'Org-created @2earl.com login accounts are login-only (no mailbox) and managed by your organization from day one, so your Security rules apply to them automatically.':
      'Kurum tarafından oluşturulan @2earl.com giriş hesapları yalnızca giriş içindir (posta kutusu yoktur) ve ilk günden itibaren kurumunuzca yönetilir; böylece Güvenlik kurallarınız otomatik uygulanır.',
    '2earl support staff cannot view your organization’s app data unless an owner opens a time-limited, read-only support ticket under Roles in apps.':
      'Bir sahip Uygulamalardaki roller altından süreli ve salt okunur bir destek talebi açmadıkça 2earl destek personeli kurumunuzun uygulama verilerini göremez.',
    'An account managed by your organization — either a login-only @2earl.com account created by an owner, or an account at your company’s verified managed domain. Your organization’s Security rules and lifecycle controls apply to it.':
      'Kurumunuz tarafından yönetilen bir hesap — bir sahibin oluşturduğu yalnızca giriş amaçlı @2earl.com hesabı veya şirketinizin doğrulanmış yönetilen alan adındaki bir hesap. Kurumunuzun Güvenlik kuralları ve yaşam döngüsü kontrolleri ona uygulanır.',
    'Domains &amp; SSO: verify your domain, connect SAML/OIDC single sign-on and SCIM directory sync, and configure Security rules (MFA, passkeys, allowed sign-in methods, session length, and IP ranges) — Security rules work right away even without a custom domain or SSO.':
      'Alan adları ve SSO: alan adınızı doğrulayın, SAML/OIDC tek oturum açma ve SCIM dizin eşitleme bağlayın, Güvenlik kurallarını (ikinci doğrulama, geçiş anahtarları, giriş yöntemleri, oturum süresi ve IP aralıkları) yapılandırın — Güvenlik kuralları özel alan adı veya SSO olmadan da hemen çalışır.',
    'Columns: <0/>. UTF-8 text or CSV, up to 100 rows per batch.':
      'Sütunlar: <0/>. UTF-8 metin veya CSV, tek seferde en fazla 100 satır.',
    'Ali Yılmaz': 'Ali Yılmaz',
    Authorization: 'Authorization',
    'Bearer … or Splunk …': 'Bearer … veya Splunk …',
    'View open support access tickets from organization owners and create a temporary support user in one click from Temporary users.':
      'Kurum sahiplerinin açtığı destek erişim taleplerini görüntüleyin ve Geçici kullanıcılar sayfasından tek tıkla geçici destek kullanıcısı oluşturun.',
    'Find by email address, name or user ID': 'E-posta, ad veya kullanıcı kimliğiyle ara',
    'Find by email, name or user ID': 'E-posta, ad veya kullanıcı kimliğiyle ara',
    'Sort order': 'Sıralama',
    'Newest first': 'Önce en yeni',
    'Oldest first': 'Önce en eski',
    'Per page': 'Sayfa başına',
    '25 / page': '25 / sayfa',
    '50 / page': '50 / sayfa',
    '100 / page': '100 / sayfa',
    '200 / page': '200 / sayfa',
    Reset: 'Sıfırla',
    'Filter accounts': 'Hesapları filtrele',
    Active: 'Aktif',
    'Customer apps': 'Müşteri uygulamaları',
    'Search events by email, user ID, IP, app or detail':
      'Olayları e-posta, kullanıcı kimliği, IP, uygulama veya ayrıntıya göre ara',
    'Search email, user ID, IP, org or detail':
      'E-posta, kullanıcı kimliği, IP, kurum veya ayrıntı ara',
    'Time range': 'Zaman aralığı',
    'All (90 days)': 'Tümü (90 gün)',
    'Last 24 hours': 'Son 24 saat',
    'Showing {0} events (up to {1} per page, times in UTC)':
      '{0} olay gösteriliyor (sayfa başına en fazla {1}, saatler UTC)',
    'Total services': 'Toplam hizmet',
    'Org enrollments': 'Kurum kayıtları',
    Shown: 'Gösterilen',
    'Scheduled / running': 'Planlanan / süren',
    'Pending notices': 'Bekleyen bildirimler',
    '{0} changed': '{0} değiştirildi',
    '{0} open help': '{0} açık yardım',
    '{0} open support help request': '{0} açık destek yardım talebi',
    '{0} open support help requests': '{0} açık destek yardım talebi',
    'Find someone by email address, name or user ID, filter by status (active, suspended, staff, managed, no second factor), and switch sort order or page size.':
      'Bir kişiyi e-posta adresi, ad veya kullanıcı kimliğiyle bulun; duruma göre (aktif, askıda, personel, yönetilen, ikinci doğrulamasız) filtreleyin ve sıralama veya sayfa boyutunu değiştirin.',
    'Short-lived accounts for app directory reviewers, demos, pilots, or troubleshooting open organization help requests.':
      'Uygulama dizini inceleyicileri, demolar, pilotlar veya açık kurum yardım taleplerini incelemek için kısa süreli hesaplar.',
    'View open support help requests from customer organizations and spin up a temporary user for that organization in one click.':
      'Müşteri kurumların açık destek yardım taleplerini görün ve tek tıkla o kurum için geçici kullanıcı oluşturun.',
    'Create a temporary user with a generated @2earl.com address and password, rotate its password, extend its expiry, or delete it early.':
      'Otomatik @2earl.com adresi ve parolasıyla geçici kullanıcı oluşturun, parolasını yenileyin, süresini uzatın veya erken silin.',
    'Temporary addresses have no mailbox; copy the password when shown.':
      'Geçici adreslerin posta kutusu yoktur; parola gösterildiğinde kopyalayın.',
    'Expired temporary users and their data across services are deleted automatically.':
      'Süresi dolan geçici kullanıcılar ve hizmetlerdeki verileri otomatik olarak silinir.',
    'API keys for automation and support tooling calling /api/v1/admin.':
      '/api/v1/admin uç noktasını çağıran otomasyon ve destek araçları için API anahtarları.',
    'Create scoped Admin or Support API keys with optional expiry dates and revoke them immediately.':
      'İsteğe bağlı son kullanma tarihli Yönetici veya Destek API anahtarları oluşturun ve istediğiniz an iptal edin.',
    'Keys never act on the owner or other staff and cannot change settings or staff roles.':
      'Anahtarlar hiçbir zaman sahip veya diğer personel üzerinde işlem yapamaz; ayarları veya personel rollerini değiştiremez.',
    'Search by email, user ID, IP network, app, or event detail, filter by event category and time range (24h, 7d, 30d, 90d), and page through results.':
      'E-posta, kullanıcı kimliği, IP ağı, uygulama veya olay ayrıntısına göre arayın; olay kategorisi ve zaman aralığına (24s, 7g, 30g, 90g) göre filtreleyip sayfalar arasında gezinin.',
    Ticket: 'Talep',
    'Only an organization owner can let 2earl staff in.':
      '2earl personeline yalnızca bir kurum sahibi izin verebilir.',
    'Open help requests': 'Açık yardım talepleri',
    'Organizations that let 2earl staff in to help. Create a temporary user for the organization if you need to sign in and assist them.':
      '2earl personeline yardım için izin veren kurumlar. Giriş yapıp destek vermeniz gerekiyorsa kurum için geçici kullanıcı oluşturun.',
    'This deletes the account and its data across services.':
      'Bu işlem hesabı ve servislerdeki verilerini siler.',
    'Delete permanently': 'Kalıcı olarak sil',
    'New temporary user': 'Yeni geçici kullanıcı',
    'e.g. OpenAI review': 'ör. OpenAI incelemesi',
    Purpose: 'Amaç',
    'App review': 'Uygulama incelemesi',
    Demo: 'Demo',
    Pilot: 'Pilot',
    'Days until it is deleted': 'Silinene kadar gün',
    'No organization': 'Kurum yok',
    'It joins as a member, to see what members see.':
      'Üyelerin gördüğünü görmesi için üye olarak katılır.',
    'Signs in with the password alone (app directories’ reviewers can’t use a second factor)':
      'Yalnızca parolayla giriş yapar (uygulama dizinlerinin inceleyicileri ikinci faktör kullanamaz)',
    'Isn’t asked for a captcha (automated reviews)': 'Captcha sorulmaz (otomatik incelemeler)',
    'Its address will be at <0/>, such as <1/>. No mailbox is needed: login never sends mail there.':
      'Adresi <0/> alan adında olur, örneğin <1/>. Posta kutusu gerekmez: login oraya hiçbir zaman e-posta göndermez.',
    'Make temporary user': 'Geçici kullanıcı oluştur',
    'Days from now': 'Bugünden itibaren gün',
    Extend: 'Uzat',
    'No temporary users.': 'Geçici kullanıcı yok.',
    'Expires soon': 'Yakında bitiyor',
    'No captcha': 'Captcha yok',
    'Expires {0} UTC': 'Bitiş {0} UTC',
    'In {0}': '{0} içinde',
    'Temporary user made': 'Geçici kullanıcı oluşturuldu',
    'Temporary user’s password changed': 'Geçici kullanıcının parolası değiştirildi',
    'Temporary user extended': 'Geçici kullanıcının süresi uzatıldı',
    'Temporary user deleted': 'Geçici kullanıcı silindi',
    'Temporary user expired': 'Geçici kullanıcının süresi doldu',
    'Accounts for an app directory’s reviewers, a demo or a pilot are on <0>Temporary users</0>.':
      'Bir uygulama dizininin inceleyicileri, bir demo ya da bir pilot için hesaplar <0>Geçici kullanıcılar</0> sayfasındadır.',
    'Accounts staff make for a while (an app directory’s review, a demo, a pilot), with a generated address that has no mailbox. They are deleted when they expire.':
      'Personelin bir süreliğine oluşturduğu hesaplar (bir uygulama dizininin incelemesi, bir demo, bir pilot); posta kutusu olmayan üretilmiş bir adresle. Süreleri dolunca silinirler.',
    'Domain of temporary users’ addresses': 'Geçici kullanıcıların adreslerinin alan adı',
    'No mailbox is needed there: login never sends mail to these addresses.':
      'Orada posta kutusu gerekmez: login bu adreslere hiçbir zaman e-posta göndermez.',
    'A new temporary user lasts, unless staff choose otherwise':
      'Personel başka bir süre seçmedikçe yeni bir geçici kullanıcının süresi',
    'Longest a temporary user may last': 'Bir geçici kullanıcının en uzun süresi',
    'Choose how many days it lasts, within the longest allowed (Settings → Temporary users).':
      'Ne kadar gün süreceğini izin verilen en uzun süre içinde seçin (Ayarlar → Geçici kullanıcılar).',
    'Choose how many days from now, within the longest allowed (Settings → Temporary users).':
      'Bugünden itibaren kaç gün olacağını izin verilen en uzun süre içinde seçin (Ayarlar → Geçici kullanıcılar).',
    'That organization isn’t active.': 'Bu kurum etkin değil.',
    'No free address could be made. Try another name.':
      'Boş bir adres oluşturulamadı. Başka bir ad deneyin.',
    'Say who it’s for, in at least two characters.':
      'Kimin için olduğunu en az iki karakterle yazın.',
    'That temporary user no longer exists.': 'Bu geçici kullanıcı artık yok.',
    'This temporary account has expired.': 'Bu geçici hesabın süresi doldu.',
    'Not for a temporary account': 'Geçici hesap için değil',
    'This account was made for a while by staff. It signs in with its address and password only, and is deleted when it expires.':
      'Bu hesap personel tarafından bir süreliğine oluşturuldu. Yalnızca adresi ve parolasıyla giriş yapar ve süresi dolunca silinir.',
    'Test accounts sign in with a password now': 'Test hesapları artık parolayla giriş yapıyor',
    'Test accounts became temporary users: sign in with the email address and password you were given.':
      'Test hesapları geçici kullanıcılar oldu: size verilen e-posta adresi ve parolayla giriş yapın.',
    Moved: 'Taşındı',
    'Not for this account': 'Bu hesap için değil',
    'This temporary account signs in with its password alone, so it can’t have a second factor.':
      'Bu geçici hesap yalnızca parolasıyla giriş yapar, bu yüzden ikinci faktörü olamaz.',
    // Email and password, sign-up, captcha (DESIGN §4.46).
    'Add a password': 'Parola ekleyin',
    'Add password': 'Parola ekle',
    'Change your password': 'Parolanızı değiştirin',
    'Change password': 'Parolayı değiştir',
    'Current password': 'Mevcut parola',
    'Remove password': 'Parolayı kaldır',
    'Remove the password…': 'Parolayı kaldır…',
    'You then sign in only the other ways your account has.':
      'Bundan sonra yalnızca hesabınızın diğer yollarıyla giriş yaparsınız.',
    'Then you can sign in with your email address and this password, as well as the ways you have now.':
      'Böylece şimdiki yollarınızın yanı sıra e-posta adresiniz ve bu parolayla da giriş yapabilirsiniz.',
    'Your new password replaces the old one and signs you out on your other devices.':
      'Yeni parolanız eskisinin yerini alır ve diğer cihazlarınızda oturumunuzu kapatır.',
    'Choose a new password to continue.': 'Devam etmek için yeni bir parola seçin.',
    'At least {0} characters. A few unrelated words make a good one.':
      'En az {0} karakter. Birbiriyle ilgisiz birkaç kelime iyi bir parola olur.',
    'At least {0} characters.': 'En az {0} karakter.',
    'Back to security': 'Güvenliğe dön',
    'Sign in with a password': 'Parolayla giriş yapın',
    'Enter your password': 'Parolanızı girin',
    'Forgot your password?': 'Parolanızı mı unuttunuz?',
    'No account yet? <0>Create one</0>': 'Hesabınız yok mu? <0>Oluşturun</0>',
    'No account yet? <0>Create one with a password</0>':
      'Hesabınız yok mu? <0>Parolayla oluşturun</0>',
    'Create an account': 'Hesap oluşturun',
    'Create account': 'Hesap oluştur',
    'We’ll email you a code to confirm the address.':
      'Adresi doğrulamak için size e-postayla bir kod göndereceğiz.',
    'Sign-up is by invitation for now: use the address you were invited with.':
      'Kayıt şimdilik davetle: davet edildiğiniz adresi kullanın.',
    'By creating an account, you agree to the <0>Terms of service</0> and acknowledge the <1>Privacy policy</1>.':
      'Hesap oluşturarak <0>Hizmet koşullarını</0> kabul etmiş ve <1>Gizlilik politikasını</1> okumuş olursunuz.',
    'I already have an account': 'Zaten bir hesabım var',
    'Reset your password': 'Parolanızı sıfırlayın',
    'Choose a new password; we’ll email a code to confirm it’s you.':
      'Yeni bir parola seçin; sizin olduğunuzu doğrulamak için e-postayla bir kod göndereceğiz.',
    'Email me a code': 'Bana kod gönder',
    'Setting a new password signs you out on every device.':
      'Yeni parola belirlemek tüm cihazlarda oturumunuzu kapatır.',
    'Create my account': 'Hesabımı oluştur',
    'Set my new password': 'Yeni parolamı belirle',
    'This form needs JavaScript to show a short check that you’re a person.':
      'Bu form, sizin bir insan olduğunuzu doğrulayan kısa bir kontrolü göstermek için JavaScript gerektirir.',
    'Confirm you’re a person, then try again.':
      'Bir insan olduğunuzu doğrulayın ve yeniden deneyin.',
    'That email address and password don’t match.': 'Bu e-posta adresi ve parola eşleşmiyor.',
    'Too many wrong passwords: this password is locked for a while. Sign in another way, or reset it.':
      'Çok fazla yanlış parola: bu parola bir süreliğine kilitlendi. Başka bir yolla giriş yapın ya da parolayı sıfırlayın.',
    'Sign in with the account you’re already using.': 'Zaten kullandığınız hesapla giriş yapın.',
    'That password is too short.': 'Bu parola çok kısa.',
    'That password is too long: at most 128 characters.':
      'Bu parola çok uzun: en fazla 128 karakter.',
    'Choose a password that isn’t your address or the name of this service.':
      'Adresiniz ya da bu hizmetin adı olmayan bir parola seçin.',
    'That password appears in known data breaches, so attackers try it first. Choose another one.':
      'Bu parola bilinen veri sızıntılarında geçiyor, bu yüzden saldırganlar önce onu dener. Başka bir parola seçin.',
    'Your current password isn’t right.': 'Mevcut parolanız doğru değil.',
    'The password is your only way in: it stays.': 'Parola tek giriş yolunuz: kalır.',
    'Password added. You can now sign in with your email address and it.':
      'Parola eklendi. Artık e-posta adresiniz ve bu parolayla giriş yapabilirsiniz.',
    'Password changed. Your other devices were signed out.':
      'Parola değiştirildi. Diğer cihazlarınızda oturum kapatıldı.',
    'Password removed.': 'Parola kaldırıldı.',
    'You can also sign in with your email address and your password.':
      'E-posta adresiniz ve parolanızla da giriş yapabilirsiniz.',
    'You already have an account': 'Zaten bir hesabınız var',
    'An account already uses this address. Sign in with it the way you usually do; you can add a password on its Security page.':
      'Bu adresi zaten bir hesap kullanıyor. Her zamanki gibi onunla giriş yapın; Güvenlik sayfasından bir parola ekleyebilirsiniz.',
    'No password to reset': 'Sıfırlanacak parola yok',
    'No account with this address signs in with a password. Sign in the way you usually do, or create an account.':
      'Bu adresle parolayla giriş yapan bir hesap yok. Her zamanki gibi giriş yapın ya da bir hesap oluşturun.',
    'Enter this code to finish creating your 2earl account:':
      '2earl hesabınızı oluşturmayı tamamlamak için bu kodu girin:',
    'Enter this code to set your new 2earl password:':
      'Yeni 2earl parolanızı belirlemek için bu kodu girin:',
    'Create my account in the same browser': 'Hesabımı aynı tarayıcıda oluştur',
    'Set my new password in the same browser': 'Yeni parolamı aynı tarayıcıda belirle',
    'Enter this code to finish creating your 2earl account. It works once, for 10 minutes.':
      '2earl hesabınızı oluşturmayı tamamlamak için bu kodu girin. Bir kez, 10 dakika boyunca geçerlidir.',
    'Enter this code to set your new 2earl password. It works once, for 10 minutes.':
      'Yeni 2earl parolanızı belirlemek için bu kodu girin. Bir kez, 10 dakika boyunca geçerlidir.',
    'Your 2earl password was changed': '2earl parolanız değiştirildi',
    'You were signed out on your other devices.': 'Diğer cihazlarınızda oturumunuz kapatıldı.',
    'Your password was changed': 'Parolanız değiştirildi',
    'The password of your 2earl account was changed, and every other device was signed out.':
      '2earl hesabınızın parolası değiştirildi ve diğer tüm cihazlarda oturum kapatıldı.',
    'Email and password': 'E-posta ve parola',
    'An address and a password, with sign-up by a code to the address and password reset by email.':
      'Bir adres ve bir parola; adrese gönderilen kodla kayıt ve e-postayla parola sıfırlama.',
    'your email and password': 'e-postanız ve parolanız',
    'your email and a password': 'e-postanız ve bir parola',
    'Must change': 'Değiştirilmeli',
    Unlock: 'Kilidi aç',
    'Require a new password': 'Yeni parola iste',
    'Never used': 'Hiç kullanılmadı',
    'Password unlocked.': 'Parolanın kilidi açıldı.',
    'They choose a new password at their next sign-in with it.':
      'Parolayla bir sonraki girişlerinde yeni bir parola seçecekler.',
    'Password added': 'Parola eklendi',
    'Password changed': 'Parola değiştirildi',
    'Password reset by email': 'Parola e-postayla sıfırlandı',
    'Password unlocked by staff': 'Parolanın kilidi personel tarafından açıldı',
    'New password required by staff': 'Personel yeni parola istedi',
    'Passwords and sign-up': 'Parolalar ve kayıt',
    'For people who sign in with an email address and a password. Passwords are never stored, only a hash; there are no rules about kinds of characters.':
      'E-posta adresi ve parolayla giriş yapan kişiler için. Parolalar hiçbir zaman saklanmaz, yalnızca özetleri; karakter türleriyle ilgili kural yoktur.',
    'Shortest password allowed': 'İzin verilen en kısa parola',
    'Wrong passwords in a row before the password is locked':
      'Parola kilitlenmeden önce art arda yanlış parola sayısı',
    'Refuse passwords that appear in known data breaches (Pwned Passwords)':
      'Bilinen veri sızıntılarında geçen parolaları reddet (Pwned Passwords)',
    Captcha: 'Captcha',
    'Cloudflare Turnstile on the forms bots abuse. It needs a site key and a secret key from the Cloudflare dashboard (Turnstile → Add widget, for this host name); until both are set, no form asks.':
      'Botların kötüye kullandığı formlarda Cloudflare Turnstile. Cloudflare panelinden bir site anahtarı ve gizli anahtar gerekir (Turnstile → Add widget, bu ana makine adı için); ikisi de ayarlanana kadar hiçbir form sormaz.',
    'Turnstile site key': 'Turnstile site anahtarı',
    'Public. The secret key is set below and never shown again.':
      'Herkese açık. Gizli anahtar aşağıda ayarlanır ve bir daha gösterilmez.',
    'Turnstile secret key': 'Turnstile gizli anahtarı',
    'Leave empty to keep it. It is stored encrypted and never shown again.':
      'Korumak için boş bırakın. Şifrelenmiş olarak saklanır ve bir daha gösterilmez.',
    'Remove the secret key: no form asks for a captcha until a new one is set.':
      'Gizli anahtarı kaldır: yenisi ayarlanana kadar hiçbir form captcha istemez.',
    'Ask on the sign-up form': 'Kayıt formunda sor',
    'Ask on the password sign-in form': 'Parolayla giriş formunda sor',
    'Ask before emailing a sign-in code': 'Giriş kodunu e-postayla göndermeden önce sor',
    'Ask on the forgotten-password form': 'Unutulan parola formunda sor',
    'Let the form through when Cloudflare can’t be reached (otherwise it is refused)':
      'Cloudflare’e ulaşılamadığında formu geçir (aksi halde reddedilir)',
    'That doesn’t look like a Turnstile secret key. The rest was saved.':
      'Bu bir Turnstile gizli anahtarına benzemiyor. Geri kalanı kaydedildi.',
    // Deletions (DESIGN §4.45).
    Deletions: 'Silmeler',
    Deletion: 'Silme',
    'Accounts, organizations, services and apps being deleted, and what is left to do.':
      'Silinmekte olan hesaplar, kurumlar, hizmetler ve uygulamalar ile geriye kalan işler.',
    All: 'Tümü',
    Failed: 'Başarısız',
    Scheduled: 'Planlandı',
    Running: 'Sürüyor',
    Restored: 'Geri alındı',
    Service: 'Hizmet',
    Restore: 'Geri al',
    'Restore organization': 'Kurumu geri al',
    'Access is taken away first, then the data. A step that fails is tried again on its own every 15 minutes; after eight tries it waits here.':
      'Önce erişim, sonra veriler kaldırılır. Başarısız olan bir adım her 15 dakikada bir kendiliğinden yeniden denenir; sekiz denemeden sonra burada bekler.',
    'No deletions.': 'Silme yok.',
    'Notices services still owe': 'Hizmetlerin henüz yerine getirmediği bildirimler',
    'Each service is told to delete its data. Failures are tried again, less often each time; after two weeks a notice is given up until someone sends it again.':
      'Her hizmete verilerini silmesi bildirilir. Başarısız olanlar her seferinde daha seyrek olarak yeniden denenir; iki hafta sonra bir bildirim, biri onu yeniden gönderene kadar bırakılır.',
    'Every service has been told.': 'Tüm hizmetlere bildirildi.',
    'Deleted account': 'Silinmiş hesap',
    'Account being deleted': 'Silinmekte olan hesap',
    'By its person': 'Sahibi tarafından',
    'By staff': 'Personel tarafından',
    'By its organization': 'Kurumu tarafından',
    'By the directory': 'Dizin tarafından',
    'Temporary account expired': 'Geçici hesabın süresi doldu',
    'Through the API': 'API üzerinden',
    'Its only owner left': 'Tek sahibi ayrıldı',
    'By its owner': 'Sahibi tarafından',
    'Asked {0}': 'İstendi: {0}',
    'Data deleted on {0}': 'Verilerin silineceği tarih: {0}',
    'Deleted on {0}': '{0} tarihinde silinecek',
    'Finished {0}': 'Bitti: {0}',
    'Step: {0} · tries: {1}': 'Adım: {0} · deneme: {1}',
    'Last error: {0}': 'Son hata: {0}',
    'Oldest {0}': 'En eskisi {0}',
    'Tries: {0}': 'Deneme: {0}',
    '{0} given up': '{0} bırakıldı',
    'It runs again within 15 minutes.': '15 dakika içinde yeniden çalışır.',
    'Nothing to try again.': 'Yeniden denenecek bir şey yok.',
    'The notices are sent again.': 'Bildirimler yeniden gönderiliyor.',
    'Accounts are deleted at once when their person or staff ask. An organization loses access at once and its data goes after the grace period; staff can restore it until then.':
      'Hesaplar, sahibi ya da personel istediğinde hemen silinir. Bir kurum erişimini hemen kaybeder ve verileri bekleme süresinden sonra silinir; personel o zamana kadar onu geri alabilir.',
    'A deleted organization can be restored for':
      'Silinen bir kurum şu süre boyunca geri alınabilir',
    'Access ends at once; its data is deleted after the grace period set on Settings, and it can be restored until then. Members keep their accounts.':
      'Erişim hemen sona erer; verileri Ayarlar’da belirlenen bekleme süresinden sonra silinir ve o zamana kadar geri alınabilir. Üyeler hesaplarını korur.',
    'Type the organization’s name exactly to delete it. Nothing was deleted.':
      'Silmek için kurumun adını tam olarak yazın. Hiçbir şey silinmedi.',
    'That organization is scheduled for deletion. Restore it first.':
      'Bu kurum silinmek üzere planlandı. Önce geri alın.',
    'That organization isn’t scheduled for deletion.': 'Bu kurum silinmek üzere planlanmadı.',
    'That organization is already being deleted.': 'Bu kurum zaten siliniyor.',
    'Organization scheduled for deletion. Access ended now; its data goes after the grace period, and it can be restored until then.':
      'Kurum silinmek üzere planlandı. Erişim şimdi sona erdi; verileri bekleme süresinden sonra silinir ve o zamana kadar geri alınabilir.',
    'Organization restored as it was.': 'Kurum olduğu gibi geri alındı.',
    'The deletion couldn’t finish. Access was taken away; it is tried again on its own (Deletions).':
      'Silme tamamlanamadı. Erişim kaldırıldı; kendiliğinden yeniden denenecek (Silmeler).',
    'That app couldn’t be deleted. It is tried again on its own (Deletions).':
      'Bu uygulama silinemedi. Kendiliğinden yeniden denenecek (Silmeler).',
    Signed: 'İmzalı',
    'No signing secret: nothing is sent': 'İmzalama sırrı yok: hiçbir şey gönderilmiyor',
    'New signing secret': 'Yeni imzalama sırrı',
    'Make signing secret': 'İmzalama sırrı oluştur',
    'The webhook’s signing secret, shown once. Give it to the service: it checks <0>X-2earl-Signature</0> (<1>t=…,v1=</1> HMAC-SHA-256 of <2>t.body</2>).':
      'Webhook’un imzalama sırrı, yalnızca bir kez gösterilir. Hizmete verin: hizmet <0>X-2earl-Signature</0> başlığını denetler (<2>t.body</2> üzerinden <1>t=…,v1=</1> HMAC-SHA-256).',
    'Signing secret made. The earlier one, if any, no longer works.':
      'İmzalama sırrı oluşturuldu. Varsa öncekisi artık çalışmaz.',
    'Remove everywhere…': 'Her yerden kaldır…',
    'Remove everywhere': 'Her yerden kaldır',
    'Turns <0>{0}</0> off for every organization using it ({1}), deletes its service accounts ({2}) and its roles, then removes it from the catalog. Tokens for it stop working. This can’t be undone.':
      '<0>{0}</0> hizmetini onu kullanan her kurum için kapatır ({1}), hizmet hesaplarını ({2}) ve rollerini siler, ardından katalogdan kaldırır. Onun için verilen belirteçler çalışmaz olur. Bu geri alınamaz.',
    'Type the service ID to confirm': 'Onaylamak için hizmet kimliğini yazın',
    'Type the service ID exactly to remove it. Nothing changed.':
      'Kaldırmak için hizmet kimliğini tam olarak yazın. Hiçbir şey değişmedi.',
    'That service has an app team. Delete the team organization first.':
      'Bu hizmetin bir uygulama ekibi var. Önce ekip kurumunu silin.',
    'The service couldn’t be removed completely. It is tried again on its own (Deletions).':
      'Hizmet tamamen kaldırılamadı. Kendiliğinden yeniden denenecek (Silmeler).',
    'Service removed everywhere.': 'Hizmet her yerden kaldırıldı.',
    'Organization scheduled for deletion': 'Kurum silinmek üzere planlandı',
    'Organization restored': 'Kurum geri alındı',
    'Organization’s data deleted': 'Kurumun verileri silindi',
    'Deletion tried again': 'Silme yeniden denendi',
    'Deletion notices sent again': 'Silme bildirimleri yeniden gönderildi',
    'Webhook signing secret made': 'Webhook imzalama sırrı oluşturuldu',
    'Service removed from every organization': 'Hizmet her kurumdan kaldırıldı',
    'The organization “{0}” was deleted': '“{0}” kurumu silindi',
    'Its members, settings and access are gone.': 'Üyeleri, ayarları ve erişimi kaldırıldı.',
    'Your organization was deleted': 'Kurumunuz silindi',
    'The organization “{0}”, which you own, was deleted with its members, settings and machine access. Accounts it managed are their people’s own again.':
      'Sahibi olduğunuz “{0}” kurumu üyeleri, ayarları ve makine erişimiyle birlikte silindi. Yönettiği hesaplar yeniden sahiplerine ait.',
    'If you didn’t expect this, reply to this email.':
      'Bunu beklemiyorsanız bu e-postayı yanıtlayın.',
    'The organization “{0}” will be deleted': '“{0}” kurumu silinecek',
    'Access ended now; its data goes on {0}.':
      'Erişim şimdi sona erdi; verileri {0} tarihinde silinecek.',
    'Your organization is scheduled for deletion': 'Kurumunuz silinmek üzere planlandı',
    'The organization “{0}”, which you own, was scheduled for deletion. Its members can’t use it any more, and its service accounts lost their access.':
      'Sahibi olduğunuz “{0}” kurumu silinmek üzere planlandı. Üyeleri artık onu kullanamaz ve hizmet hesapları erişimlerini kaybetti.',
    'Its data is deleted for good on {0}. Until then it can be restored as it was: reply to this email if that’s what you want.':
      'Verileri {0} tarihinde kalıcı olarak silinecek. O zamana kadar olduğu gibi geri alınabilir: bunu istiyorsanız bu e-postayı yanıtlayın.',
    'Every deletion of an account, organization, service or app, while it runs and after, and the notices services still owe.':
      'Bir hesabın, kurumun, hizmetin ya da uygulamanın her silinmesi, sürerken ve sonrasında, ve hizmetlerin henüz yerine getirmediği bildirimler.',
    'Restore an organization during its grace period.':
      'Bir kurumu bekleme süresi içinde geri alın.',
    'Try a deletion again after it stopped, and send given-up notices again.':
      'Duran bir silmeyi yeniden deneyin ve bırakılmış bildirimleri yeniden gönderin.',
    'Access is taken away before data: a deletion that stops halfway leaves nobody signed in.':
      'Erişim verilerden önce kaldırılır: yarıda kalan bir silme kimseyi oturumda bırakmaz.',
    'A finished account deletion no longer names the person: only a random reference stays.':
      'Tamamlanmış bir hesap silme artık kişiyi adlandırmaz: yalnızca rastgele bir başvuru kalır.',
    // Words and addresses (DESIGN §4.44).
    'Names, links, limits and lifetimes for the whole service. A change counts from the next request; no deploy.':
      'Tüm hizmet için adlar, bağlantılar, sınırlar ve süreler. Değişiklik bir sonraki istekten itibaren geçerlidir; dağıtım gerekmez.',
    'Brand and links': 'Marka ve bağlantılar',
    'The name people see, and where the links on every page and in every email go. Leave a link empty to hide it.':
      'Kişilerin gördüğü ad ve her sayfadaki ve her e-postadaki bağlantıların gittiği yer. Bir bağlantıyı gizlemek için boş bırakın.',
    'The name people see': 'Kişilerin gördüğü ad',
    Website: 'Web sitesi',
    'An https address.': 'Bir https adresi.',
    'Privacy policy': 'Gizlilik politikası',
    'An https address. {locale} is replaced by the page’s language. Empty hides the link.':
      'Bir https adresi. {locale} yerine sayfanın dili gelir. Boş bırakılırsa bağlantı gizlenir.',
    'Data processing terms': 'Veri işleme koşulları',
    'Contact page': 'İletişim sayfası',
    'Our own domains': 'Kendi alan adlarımız',
    'One per line. Only addresses at these domains, and their subdomains, become links in emails.':
      'Her satıra bir tane. E-postalarda yalnızca bu alan adlarındaki ve alt alan adlarındaki adresler bağlantı olur.',
    Mail: 'E-posta',
    'Who emails seem to come from and where replies go. The sending address itself is set when the Worker is deployed.':
      'E-postaların kimden geliyor göründüğü ve yanıtların nereye gittiği. Gönderen adresin kendisi Worker dağıtılırken belirlenir.',
    'Sender name': 'Gönderen adı',
    'Replies go to': 'Yanıtların gideceği adres',
    'Address people can write to': 'Kişilerin yazabileceği adres',
    'Sign-in codes one address may be sent in an hour':
      'Bir adrese bir saatte gönderilebilecek giriş kodu sayısı',
    'Sign-in codes one address may be sent in a day':
      'Bir adrese bir günde gönderilebilecek giriş kodu sayısı',
    'Sign-in codes one network may ask for in an hour':
      'Bir ağın bir saatte isteyebileceği giriş kodu sayısı',
    'Sign-in codes the whole service sends in a day':
      'Tüm hizmetin bir günde gönderdiği giriş kodu sayısı',
    '“{0}” isn’t valid: {1} Nothing was saved.':
      '“{0}” geçerli değil: {1} Hiçbir şey kaydedilmedi.',
    'one line, not too long.': 'tek satır, çok uzun olmamalı.',
    'an https address.': 'bir https adresi.',
    'one email address.': 'tek bir e-posta adresi.',
    'one of the choices.': 'seçeneklerden biri.',
    'one valid entry per line.': 'her satıra geçerli bir giriş.',
    'The organization uses only the services turned on here. Turn one on once the agreement with the organization is in place: from then it appears in the organization (service accounts, roles), and its people have its roles. Suspended, they have none until you resume it.':
      'Kurum yalnızca burada açılan hizmetleri kullanır. Kurumla sözleşme yapıldığında bir hizmeti açın: o andan itibaren hizmet kurumda görünür (hizmet hesapları, roller) ve kurumun kişileri hizmetin rollerine sahip olur. Askıdayken siz devam ettirene kadar hiçbirine sahip değildir.',
    'Every 2earl service is defined here, not in login’s code: its address, scopes, permissions and roles. A service is then turned on for each organization that uses it, on the organization’s page under Organizations. Disabling a service stops it for everyone at once and keeps what organizations set up.':
      'Her 2earl hizmeti login’in kodunda değil burada tanımlanır: adresi, kapsamları, izinleri ve rolleri. Bir hizmet daha sonra onu kullanan her kurum için, Kurumlar altındaki kurum sayfasında açılır. Bir hizmeti devre dışı bırakmak onu herkes için aynı anda durdurur ve kurumların kurduklarını korur.',
    'The catalog of 2earl services: resources, consent scopes, permissions and roles.':
      '2earl hizmetlerinin kataloğu: kaynaklar, onay kapsamları, izinler ve roller.',
    'No services yet.': 'Henüz hizmet yok.',
    Enabled: 'Etkin',
    'Customer app': 'Müşteri uygulaması',
    'Org events': 'Kurum olayları',
    'Has a team': 'Ekibi var',
    'Endpoints: {0}': 'Uç noktalar: {0}',
    'Organizations it is on for: {0} · Service accounts: {1}':
      'Açık olduğu kurumlar: {0} · Hizmet hesapları: {1}',
    'Deletion binding: <0/>': 'Silme bağlaması: <0/>',
    'Deletion webhook: <0/>': 'Silme webhook’u: <0/>',
    'Register a new service': 'Yeni hizmet kaydet',
    'Register service': 'Hizmeti kaydet',
    'Service ID (lowercase, e.g. billing; never changes)':
      'Hizmet kimliği (küçük harf, ör. billing; hiç değişmez)',
    'Display name': 'Görünen ad',
    'Canonical resource URL (https): the audience of its tokens':
      'Kanonik kaynak URL’si (https): belirteçlerinin hedef kitlesi',
    'Scopes (one per line: <0/>)': 'Kapsamlar (her satıra bir tane: <0/>)',
    'Endpoints (optional JSON): narrower addresses of the service, each with some of its scopes':
      'Uç noktalar (isteğe bağlı JSON): hizmetin daha dar adresleri, her biri kapsamlarının bir kısmıyla',
    'First-party clients (optional JSON): scopes only these client IDs may ask for, such as the app’s own sign-in. Organizations can’t give these scopes to service accounts':
      'Birinci taraf istemciler (isteğe bağlı JSON): yalnızca bu istemci kimliklerinin isteyebileceği kapsamlar, örneğin uygulamanın kendi girişi. Kurumlar bu kapsamları hizmet hesaplarına veremez',
    'Account deletion and export: Service Binding name (optional; must exist in login’s wrangler.jsonc)':
      'Hesap silme ve dışa aktarma: Service Binding adı (isteğe bağlı; login’in wrangler.jsonc dosyasında bulunmalıdır)',
    'Account deletion: webhook URL (optional, https; needs no deploy)':
      'Hesap silme: webhook URL’si (isteğe bağlı, https; dağıtım gerektirmez)',
    'The resource checks DPoP proofs': 'Kaynak DPoP kanıtlarını denetler',
    'Keeps data for organizations: tell it when one is deleted':
      'Kurumlar için veri tutar: bir kurum silindiğinde ona bildir',
    'Permissions and roles (optional JSON manifest: permissions, roles, orgDefaults, staffDefaults, teamDefaults, scopeGrants, customers, enrolPermission, enrolOnInvite, selfService, supportRole, exclusive, resourceTypes)':
      'İzinler ve roller (isteğe bağlı JSON bildirimi: permissions, roles, orgDefaults, staffDefaults, teamDefaults, scopeGrants, customers, enrolPermission, enrolOnInvite, selfService, supportRole, exclusive, resourceTypes)',
    'Removes <0>{0}</0> (<1/>) from the catalog. Tokens for it stop working.':
      '<0>{0}</0> (<1/>) hizmetini katalogdan kaldırır. Bu hizmetin belirteçleri çalışmayı bırakır.',
    billing: 'billing',
    '2earl Billing': '2earl Billing',
    BILLING_EVENTS: 'BILLING_EVENTS',
    'Saved "{0}".': '“{0}” kaydedildi.',
    'Service enabled.': 'Hizmet etkinleştirildi.',
    'Service disabled.': 'Hizmet devre dışı bırakıldı.',
    'Service deleted.': 'Hizmet silindi.',
    'Organizations still use that service (turned on, a service account or its team). Disable it instead, or turn it off for them first.':
      'Kurumlar bu hizmeti hâlâ kullanıyor (açık, bir hizmet hesabı veya ekibi var). Bunun yerine devre dışı bırakın ya da önce onlar için kapatın.',
    'That service is no longer in the catalog.': 'Bu hizmet artık katalogda değil.',
    'Another service already answers at one of these addresses.':
      'Bu adreslerden birinde zaten başka bir hizmet yanıt veriyor.',
    'Sign in again to continue.': 'Devam etmek için yeniden giriş yapın.',
    'Account events it hears (by its binding’s <0/>, else its signed webhook)':
      'Duyduğu hesap olayları (bağlantısının <0/> yöntemiyle, yoksa imzalı webhook’uyla)',
    'Accounts: created, suspended, reactivated':
      'Hesaplar: oluşturulması, askıya alınması, yeniden etkinleştirilmesi',
    'Memberships of organizations that use it': 'Onu kullanan kuruluşlardaki üyelikler',
    'Organizations that use it: created, renamed, suspended, deleted, apps':
      'Onu kullanan kuruluşlar: oluşturulması, adının değişmesi, askıya alınması, silinmesi, uygulamaları',
    Memberships: 'Üyelikler',
    '{0} events given up': '{0} olay bırakıldı',
    'The events are sent again.': 'Olaylar yeniden gönderiliyor.',
    '(optional)': '(isteğe bağlı)',
    '{0} sent this week': 'Bu hafta {0} gönderildi',
    '{0} failed': '{0} başarısız',
    'Last error {0}: <0/>': 'Son hata {0}: <0/>',
    'Ask on the password and code forms only after this many failed sign-ins or code requests from the network in an hour (0: always ask)':
      'Parola ve kod formlarında yalnızca ağdan bir saat içinde bu kadar başarısız giriş ya da kod isteği olduktan sonra sor (0: her zaman sor)',
    'People to invite': 'Davet edilecek kişiler',
    'Invite many at once': 'Birçok kişiyi aynı anda davet et',
    'Mail settings': 'E-posta ayarları',
    'One person a line: an email address, and a role if it isn’t the one chosen below (member, admin or auditor). Paste the list or choose a CSV file; up to 100 at a time.':
      'Her satıra bir kişi: bir e-posta adresi ve aşağıda seçilenden farklıysa bir rol (member, admin ya da auditor; üye, yönetici ya da denetçi de olur). Listeyi yapıştırın ya da bir CSV dosyası seçin; bir seferde en çok 100 kişi.',
    'Or a CSV file <0>(optional)</0>': 'Ya da bir CSV dosyası <0>(isteğe bağlı)</0>',
    'Unless a line says otherwise': 'Satırda başkası yazmıyorsa',
    'Send invitations': 'Davetleri gönder',
    Working: 'Çalışıyor',
    Failing: 'Başarısız oluyor',
    'Some failed': 'Bazıları başarısız',
    'Mail delivery': 'E-posta teslimi',
    '{0} email could not be sent since yesterday': 'Dünden beri {0} e-posta gönderilemedi',
    '{0} emails could not be sent since yesterday': 'Dünden beri {0} e-posta gönderilemedi',
    '{0} account events given up: a service didn’t take them for two weeks':
      '{0} hesap olayı bırakıldı: bir hizmet onları iki hafta boyunca almadı',
    'First page': 'İlk sayfa',
    'Next page': 'Sonraki sayfa',
    Pages: 'Sayfalar',
    'Not invited': 'Davet edilmeyenler',
    'Not an email address': 'E-posta adresi değil',
    'Unknown role: use member, admin or auditor':
      'Bilinmeyen rol: member, admin ya da auditor kullanın',
    'Already in the list': 'Listede zaten var',
    'Already a member': 'Zaten üye',
    'Already invited': 'Zaten davet edilmiş',
    'The organization is full': 'Kuruluş dolu',
    'Over today’s invitation limit': 'Bugünkü davet sınırının üstünde',
    'Over 100 in one go': 'Bir seferde 100’ün üstünde',
    '{0} invitation sent.': '{0} davet gönderildi.',
    '{0} invitations sent.': '{0} davet gönderildi.',
    'No invitation was sent.': 'Hiç davet gönderilmedi.',
    'Add at least one email address.': 'En az bir e-posta adresi ekleyin.',
    'The file is too large: 64 KB at most.': 'Dosya çok büyük: en çok 64 KB.',
    'The list is too long: 64 KB at most.': 'Liste çok uzun: en çok 64 KB.',
    'Icon URL (optional, https: PNG, JPEG, WebP, ICO or SVG; empty uses the site’s own icon)':
      'Simge adresi (isteğe bağlı, https: PNG, JPEG, WebP, ICO ya da SVG; boşsa sitenin kendi simgesi kullanılır)',
    'The icon URL must be https.': 'Simge adresi https olmalı.',
    'Choose where to sign out.': 'Nereden çıkış yapacağınızı seçin.',
    'Sign out of': 'Çıkış yapılacak yer',
    'Only {0}': 'Yalnızca {0}',
    'Only this app': 'Yalnızca bu uygulama',
    'You stay signed in to 2earl and to its other apps in this browser.':
      'Bu tarayıcıda 2earl’de ve diğer 2earl uygulamalarında oturumunuz açık kalır.',
    'All 2earl apps in this browser': 'Bu tarayıcıdaki tüm 2earl uygulamaları',
    'Signs you out of 2earl and of every 2earl app you use in this browser.':
      'Bu tarayıcıda 2earl’den ve kullandığınız tüm 2earl uygulamalarından çıkış yapar.',
    Everywhere: 'Her yerde',
    'Every browser and device where you’re signed in to 2earl, and every 2earl app there.':
      '2earl’de oturum açtığınız tüm tarayıcı ve cihazlar ile oradaki tüm 2earl uygulamaları.',
    'This browser and 1 other browser or device, and every 2earl app on them.':
      'Bu tarayıcı, 1 başka tarayıcı veya cihaz ve bunlardaki tüm 2earl uygulamaları.',
    'This browser and {0} other browsers or devices, and every 2earl app on them.':
      'Bu tarayıcı, {0} başka tarayıcı veya cihaz ve bunlardaki tüm 2earl uygulamaları.',
    'You signed out of {0}. Do you want to sign out of more?':
      '{0} uygulamasından çıkış yaptınız. Başka yerlerden de çıkış yapmak ister misiniz?',
    'You signed out of {0}.': '{0} uygulamasından çıkış yaptınız.',
    'You signed out of an app. Do you want to sign out of more?':
      'Bir uygulamadan çıkış yaptınız. Başka yerlerden de çıkış yapmak ister misiniz?',
    'You signed out of an app.': 'Bir uygulamadan çıkış yaptınız.',
    'Do you want to sign out of more?': 'Başka yerlerden de çıkış yapmak ister misiniz?',
    'Apps you connected yourself, such as assistants and the command line, keep their access. Manage them under Connected apps.':
      'Asistanlar ve komut satırı gibi kendiniz bağladığınız uygulamaların erişimi sürer. Bunları Bağlı uygulamalar bölümünden yönetebilirsiniz.',
    'Apps you connected yourself, such as assistants and the command line, keep their access.':
      'Asistanlar ve komut satırı gibi kendiniz bağladığınız uygulamaların erişimi sürer.',
    'Manage them under Connected apps.': 'Bunları Bağlı uygulamalar bölümünden yönetebilirsiniz.',
    // UX modernization strings
    Integrations: 'Entegrasyonlar',
    Operations: 'İşlemler',
    'Show password': 'Parolayı göster',
    'Copy key': 'Anahtarı kopyala',
    'Copy all': 'Tümünü kopyala',
    'Download .txt': '.txt indir',
    Print: 'Yazdır',
    View: 'Görüntüle',
    'Create new codes…': 'Yeni kodlar oluşturun…',
    'Your current recovery codes will stop working immediately.':
      'Mevcut kurtarma kodlarınız hemen geçersiz olur.',
    'Reset group…': 'Grubu sıfırla…',
    'Create a service account': 'Hizmet hesabı oluştur',
    'Back to password sign-in': 'Parolayla girişe dönün',
    'Use a different address': 'Farklı bir adres kullanın',
    'Go to sign-in': 'Giriş sayfasına gidin',
    'Check the link, or go back to sign in.':
      'Bağlantıyı kontrol edin ya da giriş sayfasına dönün.',
    'Didn’t get it? Check your spam folder — codes can take a minute.':
      'Gelmedi mi? İstenmeyen posta klasörünüzü kontrol edin; kodların ulaşması bir dakika sürebilir.',
    'Sign out of 2earl and every 2earl app in this browser.':
      'Bu tarayıcıda 2earl’den ve tüm 2earl uygulamalarından çıkış yapın.',
    'Enter your work email address and we’ll send you to your organization’s sign-in.':
      'İş e-posta adresinizi yazın; sizi kurumunuzun giriş sayfasına yönlendirelim.',
    'Name <0>optional</0>': 'Ad <0>isteğe bağlı</0>',
    'Confirming password for <0>{0}</0>.': '<0>{0}</0> için parolayı doğruluyorsunuz.',
    'Keep them in a password manager or somewhere safe.':
      'Bunları bir parola yöneticisinde ya da güvenli bir yerde saklayın.',
    'If you can’t use your passkey or app, each of these codes lets you in once. This is the only time they’re shown — save them before leaving or refreshing.':
      'Geçiş anahtarınızı ya da uygulamanızı kullanamadığınızda bu kodların her biri bir kez giriş yapmanızı sağlar. Yalnızca bir kez gösterilir; sayfadan ayrılmadan ya da yenilemeden kaydedin.',
    'Your 2earl account and its sessions are gone, and connected apps no longer have access.':
      '2earl hesabınız ve oturumları silindi; bağlı uygulamaların artık erişimi yok.',
    'If you signed in with Google, Google still lists 2earl among the apps you signed in to. You can remove it in your Google Account under Security → Your connections to third-party apps & services.':
      'Google ile giriş yaptıysanız, Google hâlâ giriş yaptığınız uygulamalar arasında 2earl’ü listeler. Google Hesabınızda Güvenlik → Üçüncü taraf uygulama ve hizmetlerle bağlantılarınız altından kaldırabilirsiniz.',
    'This account is managed by “{0}”. Ask an owner there to delete it.':
      'Bu hesap “{0}” tarafından yönetiliyor. Silinmesi için oradaki bir sahibe başvurun.',
    'One account signs you in to every 2earl service: Emanet, KYC, Prompt Share and the apps you connect.':
      'Tek bir hesapla her 2earl hizmetine giriş yaparsınız: Emanet, KYC, Prompt Share ve bağladığınız uygulamalar.',
    'Sign in with Google, with a code we email you, with a password, or with a passkey once you’ve added one.':
      'Google ile, e-postayla gönderdiğimiz bir kodla, parolayla ya da ekledikten sonra bir geçiş anahtarıyla giriş yapın.',
    'a password': 'parolayla',
    password: 'parola',
  },
};
