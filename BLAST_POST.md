[size=5][b]Amazing Online: разбор 223/252, ключи от 12.12 и спуфер. Бесплатно[/b][/size]

На этой неделе я повесил этот материал в соседней теме за 220$: https://www.blast.hk/threads/259952/. За всё время ни одного покупателя, только «гой найдётся». Пока ждал, клиент обновили и провернули оба внутренних ключа, старые пары с 08.12 перестали работать. Раз продать не вышло, выкладываю всё бесплатно. Тут не пересказ, а байты, адреса и код, который собирается и работает.

Репозиторий: https://github.com/pnwjdw/Amazing-Spoofer-And-Decrypted-Packets

Там исходники логгера и спуфера, PDF с разбором цепочки, дампы [icode]aggmain.asi[/icode] и [icode]azmp.dll[/icode] с RVA, векторы для самопроверки. Лицензия Apache 2.0, берите и правьте.

Сразу оговорюсь: готовый плагин хуков не ставит. Он цепляется к живому [icode]RakClient[/icode] через штатный [icode]RakNet::AttachPlugin[/icode] и смотрит внутренние пакеты до отправки и после приёма. Хуки ниже нужны только чтобы один раз снять новые ключи после ротации, в бою они не висят.

[size=3][b]Что случилось 12.12[/b][/size]

В сборке от 12.12 провернули обе внутренние пары: [icode]DF 4E[/icode] и [icode]DF 19[/icode]. Форматы не трогали, паддинг не трогали, поменяли только ключ и IV. Старый ключ [icode]DF 4E[/icode] и старый ключ приветствия теперь дают мусор, [icode]UnpadPkcs7[/icode] отваливается на первом же блоке. Сессионный слой [icode]DF 63[/icode] остался прежним: AES-128 на входящих, AES-256 с ключом [icode]HMAC-SHA256(sessionKey, u32 LE nonce)[/icode] на исходящих, ключ сессии по-прежнему живёт в синглтоне [icode]packet_encryption[/icode] по смещению [icode]0xF6[/icode] и добывается из рантайма.

Новые пары, снятые с живой сессии:

[code]
DF 4E  key (ascii) 66wh8CteeNEokPL0
       key (hex)   36 36 77 68 38 43 74 65 65 4e 45 6f 6b 50 4c 30
       iv          5e 7e ac 4a e7 67 61 5a c8 f5 fc 67 28 d4 3c af

DF 19  key         b9 97 93 1f 91 39 1d 14 8b 19 c8 00 99 dc 92 d2
       iv          9c b2 60 3b 02 c4 83 2a ac ef ba 41 38 05 90 c9
[/code]

Оба слоя — AES-128-CBC, PKCS#7, статический IV. Никакой соли, никакого nonce и никакой привязки к сессии в этих конвертах нет, поэтому пара подставляется в декодер один раз и живёт до следующей ротации.

[size=3][b]Откуда пары берутся[/b][/size]

[icode]aggmain.asi[/icode] на диске упакован VMP. В памяти он распаковывается, живой пролог выглядит обычно:

[code]
55                push ebp
8B EC             mov ebp, esp
6A FF             push -1
68 xx xx xx xx    push SEH
64 A1 00 00 00 00 mov eax, fs:[0]
[/code]

Дальше по образу есть обёртка AES-CBC и расписание ключа. На дампе с базой [icode]0x5AC00000[/icode] это RVA [icode]0xC5770[/icode] и [icode]0xC5E00[/icode], то есть VA [icode]0x5ACC5770[/icode] и [icode]0x5ACC5E00[/icode]. База каждый запуск новая, RVA внутри билда держатся, поэтому все адреса считаются от [icode]GetModuleHandleA("aggmain.asi")[/icode].

Обёртка [icode]0xC5770[/icode] — [icode]__cdecl[/icode], аргументы лежат в стеке:

[code]
[ebp+08]  указатель на вход
[ebp+0C]  длина входа
[ebp+10]  ключ
[ebp+14]  длина ключа (16, 24 или 32)
[ebp+18]  IV
[ebp+1C]  выход
[ebp+20]  ёмкость выхода
[ebp+24]  флаг: 1 шифровать, 0 расшифровать
[/code]

Вот её начало, по нему всё и видно:

[code]
5ACC5770  55                push ebp
5ACC5771  8BEC              mov ebp, esp
5ACC5773  6AFF              push -1
5ACC5775  6815352C5B        push 0x5B2C3515
5ACC577A  64A100000000      mov eax, fs:[0]
5ACC5780  50                push eax
5ACC5781  83EC3C            sub esp, 0x3C
5ACC5784  A1001EE35B        mov eax, [0x5BE31E00]
5ACC5789  33C5              xor eax, ebp
...
5ACC579A  8B4508            mov eax, [ebp+8]     ; вход
5ACC579D  8B750C            mov esi, [ebp+0xC]   ; длина
5ACC57A0  8BD6              mov edx, esi
5ACC57A2  8B7D1C            mov edi, [ebp+0x1C]  ; выход
5ACC57A5  8945D8            mov [ebp-0x28], eax
5ACC57A8  8B4510            mov eax, [ebp+0x10]  ; ключ
5ACC57AB  8945D0            mov [ebp-0x30], eax
5ACC57AE  8B4518            mov eax, [ebp+0x18]  ; IV
5ACC57B1  8945C4            mov [ebp-0x3C], eax
5ACC57B4  8A4524            mov al, [ebp+0x24]   ; флаг
...
5ACC57D9  8B4D14            mov ecx, [ebp+0x14]  ; длина ключа
5ACC57DC  83F910            cmp ecx, 0x10
5ACC57DF  7414              je  ok
5ACC57E1  83F918            cmp ecx, 0x18
5ACC57E4  740F              je  ok
5ACC57E6  83F920            cmp ecx, 0x20
5ACC57E9  740A              je  ok
5ACC57EB  B802000000        mov eax, 2
5ACC57F0  E946020000        jmp out
[/code]

Чуть ниже обёртка зовёт расписание:

[code]
5ACC5814  51                push ecx             ; длина ключа
5ACC5815  FF75D0            push [ebp-0x30]      ; ключ
5ACC5818  8D45B8            lea eax, [ebp-0x48]
5ACC581B  50                push eax             ; контекст расписания
5ACC581C  E8DF050000        call 0x5ACC5E00
5ACC5821  83C40C            add esp, 0xC
[/code]

А само расписание сразу читает длину и ключ:

[code]
5ACC5E00  55                push ebp
5ACC5E01  8BEC              mov ebp, esp
5ACC5E27  8B4D10            mov ecx, [ebp+0x10]  ; длина ключа
5ACC5E2A  83F910            cmp ecx, 0x10
5ACC5E2D  740E              je  ok
5ACC5E2F  83F918            cmp ecx, 0x18
5ACC5E32  7409              je  ok
5ACC5E34  83F920            cmp ecx, 0x20
5ACC5E37  0F8504040000      jne fail
...
5ACC5F7B  8B550C            mov edx, [ebp+0xC]   ; ключ
5ACC5F7E  83FE04            cmp esi, 4
5ACC5F81  722F              jb  copy_one
...
5ACC5FA1  E8DAF65B00        call memcpy
[/code]

Значит, ловить надо вход расписания: указатель ключа в [icode][ebp+0xC][/icode], длина в [icode][ebp+0x10][/icode]. Фильтр по длине [icode]16[/icode] отсекает сессионные ключи на 32 байта и мусор от хешей.

Хук ставится на 5 байт входа. Пять — потому что на [icode]+5[/icode] начинается [icode]push imm32[/icode] с операндом SEH, и если переписать больше, адрес обработчика поедет. Если на входе уже стоит [icode]E9[/icode] от VMP или другого хука, читаем его rel32 и прыгаем на цель, иначе проигрываем первые пять байт сами.

[code]
typedef DWORD (__cdecl *ks_t)(void* ctx, const BYTE* key, DWORD len);

static ks_t  g_ksOld;
static BYTE* g_ksBack;

__declspec(naked) static DWORD ksTramp(void)
{
    __asm {
        mov eax, g_ksOld
        test eax, eax
        jnz go
        push ebp
        mov ebp, esp
        push -1
    go:
        mov eax, g_ksBack
        jmp eax
    }
}

static DWORD __cdecl ksHold(void* ctx, const BYTE* key, DWORD len)
{
    if (len == 16 && key)
        log16(key);
    return ((ks_t)ksTramp)(ctx, key, len);
}
[/code]

Установка:

[code]
static const BYTE kPrologue[5] = {0x55, 0x8B, 0xEC, 0x6A, 0xFF};

BOOL patch(BYTE* base)
{
    BYTE* at = base + 0xC5E00;
    BYTE  stub[5] = {0xE9};
    DWORD old;

    if (at[0] == 0xE9)
        g_ksOld = (ks_t)(at + 5 + *(DWORD*)(at + 1));
    else if (!memcmp(at, kPrologue, 5))
        g_ksOld = NULL;
    else
        return FALSE;

    g_ksBack = at + 5;
    *(DWORD*)(stub + 1) = (DWORD)ksHold - (DWORD)(at + 5);
    VirtualProtect(at, 16, PAGE_EXECUTE_READWRITE, &old);
    memcpy(at, stub, 5);
    VirtualProtect(at, 16, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, 16);
    return TRUE;
}
[/code]

[icode]aggmain.asi[/icode] выгружается при реконнекте, поэтому нужен сторож: раз в 20 мс смотреть [icode]GetModuleHandleA[/icode], при смене базы или при возврате пролога ставить заново. Без этого после первого разрыва хука нет.

Тот же приём на обёртке [icode]0xC5770[/icode] даёт готовый вход и выход, IV и флаг. При [icode]flag=1[/icode] в лог уходят открытые данные. Так и вылезло приветствие:

[code]
WC flag=1 len=50 cap=64 key=b997931f91391d148b19c80099dc92d2 iv=9cb2603b02c4832aacefba41380590c9
IN  3539376334383139333864343335353439666263343762653035336565646239663432643937626363656434353534345f01
OUT 4a278f22b55e391f22db18c4a4f37a811d9bb6b51c19d494bd1fc6fcd438819a72f98806a211db0d3a43492e8f7d1903566caace5b4322434b91fcc3da881faf
[/code]

[icode]IN[/icode] — 50 байт открытого токена, [icode]OUT[/icode] — 64 байта шифртекста, включая целый блок паддинга [icode]0x0E[/icode]. Повторное шифрование того же [icode]IN[/icode] тем же ключом и IV даёт этот [icode]OUT[/icode] байт в байт. Это и есть доказательство, что пара настоящая, а не угаданная.

Сразу за приветствием ушёл пакет личности, в нём ключ уже ascii:

[code]
KS len=16 key=3636776838437465654e456f6b504c30
WC flag=1 len=178 cap=192 key=3636776838437465654e456f6b504c30 iv=5e7eac4ae767615ac8f5fc6728d43caf
[/code]

[icode]3636...4c30[/icode] — это [icode]66wh8CteeNEokPL0[/icode]. Дальше по логу тот же ключ виден на кадре с длиной 224 и на каждом следующем пакете личности.

[size=3][b]Конверт DF 4E[/b][/size]

Заголовок записи:

[code]
DF 4E | u32 LE длина открытых данных | u32 LE длина шифртекста | шифртекст с offset 10
[/code]

Длина шифртекста обязана быть кратной 16, паддинг — от 1 до 16 байт, а после снятия PKCS#7 размер должен совпасть с заявленной открытой длиной. Без всех трёх проверок случайный [icode]DF 4E[/icode] в потоке даёт ложное срабатывание.

Открытые данные — пакет личности:

[code]
01 10 | тип | количество полей | флаги | (u16 LE длина | значение)...
[/code]

Типы и поля, которые правит спуфер:

[code]
0x00  4 поля  GUID (36, верхний регистр), CPU ID (16), PCI ID (62), HID (51)
0x04  5 полей  монитор (38), серийник (12), хеш лаунчера (64),
               хеш железа (40, нижний регистр), устройство записи (55)
0x09  4 поля  модель CPU (36), модель GPU (26), ОС (10), хеш системы (32)
0x0D  2 поля  две заглушки по 5 байт
0x0F  2 поля  сервисное устройство (64), хеш железа (40), флаг 1:
               первое поле идёт без префикса длины и занимает 64 байта,
               второе тянется до конца записи
[/code]

Реальный кадр [icode]DF 4E[/icode] из лога, начало:

[code]
DF 4E B2 00 00 00 C0 00 00 00 F3 B2 78 0C 1E C7 1A 70
D2 3C 1B 50 36 A9 88 8E 6A DA 20 B4 F1 45 37 37 C9 01
...
[/code]

[icode]0xB2[/icode] — 178 открытых байт, [icode]0xC0[/icode] — 192 шифртекста, паддинг 14 байт [icode]0x0E[/icode]. Расшифровка даёт:

[code]
01 10 00 04 00 24 00 44 44 32 31 36 46 42 42 2D 39 46
36 46 2D 43 31 45 43 2D 37 35 37 31 2D 33 30 43 35 39
39 42 36 32 38 35 35 10 00 42 46 45 42 46 42 46 46 30
30 30 39 30 36 37 35 3E 00 50 43 49 5C 56 45 4E 5F ...
[/code]

Тут [icode]0x24[/icode] — 36 байт GUID, [icode]0x10[/icode] — 16 байт CPU ID, [icode]0x3E[/icode] — 62 байта PCI. 178 = 5 байт заголовка + 36 + 16 + 62 + 51 + 8 байт префиксов длины. Полный вектор на 202 байта и ожидаемые 178 байт лежат в [icode]src/dllmain.cpp[/icode], функция [icode]Inner4ESmoke[/icode].

Декодер:

[code]
if (p[0] == 0xDF && p[1] == 0x4E && size >= 10)
{
    u32 plain  = le32(p + 2);
    u32 cipher = le32(p + 6);
    u32 pad    = cipher - plain;

    if (cipher && cipher % 16 == 0 && 10 + cipher <= size
        && pad >= 1 && pad <= 16)
    {
        aes128_cbc_decrypt(kDf4E, ivDf4E, p + 10, cipher, out);
        if (!unpad_pkcs7(out, cipher, &len) || len != plain)
            return false;
        return true;
    }
}
[/code]

Срабатывает и кадр, где открытых данных ровно 224 байта: PKCS#7 добавляет целый блок [icode]0x10[/icode], шифртекст 240, паддинг 16. Старый код с проверкой «паддинг меньше 16» такие кадры выбрасывал. В текущем репозитории [icode]Inner4EPadBlockSmoke[/icode] держит этот случай.

[size=3][b]Приветствие DF 19[/b][/size]

Заголовок записи ровно два байта, шифртекст сразу за ним:

[code]
DF 19 | AES-128-CBC(ключ, статический IV) | 64 байта
[/code]

64 байта — это 50 байт токена и 14 байт паддинга [icode]0x0E[/icode]. Токен:

[code]
[0..7]   8 байт префикса, в замере 59 7c 48 19 38 d4 35 54
[8..47]  40 символов hwid, нижний регистр hex
[48]     маркер сборки, окно 0x55..0x65, в замере 0x5F
[49]     второй маркер, не больше 0x10, в замере 0x01
[/code]

Полный кадр из живой сессии:

[code]
DF 19 4A 27 8F 22 B5 5E 39 1F 22 DB 18 C4 A4 F3 7A
81 1D 9B B6 B5 1C 19 D4 94 BD 1F C6 FC D4 38 81 9A
72 F9 88 06 A2 11 DB 0D 3A 43 49 2E 8F 7D 19 03 56
6C AA CE 5B 43 22 43 4B 91 FC C3 DA 88 1F AF
[/code]

Расшифровка:

[code]
597c481938d435549fbc47be053eedb9f42d97bcced45544
5F 01
[/code]

[icode]38d4...5544[/icode] — hwid из поля [icode]0x04[/icode], тот же, что уходит в пакет личности. Приветствие уходит раз за запуск клиента, сразу после коннекта и до пакетов личности. Хук надо ставить заранее, иначе кадр не поймать.

Декодер и правка:

[code]
if (p[0] == 0xDF && p[1] == 0x19 && (size - 2) % 16 == 0)
{
    n = size - 2;
    aes128_cbc_decrypt(kDf19, ivDf19, p + 2, n, token);
    if (!unpad_pkcs7(token, n, &len) || len != 50)
        return false;
    if (!is_hex_lower(token + 8, 40))
        return false;
    if (token[48] < 0x55 || token[48] > 0x65 || token[49] > 0x10)
        return false;

    memcpy(token + 8, new_hwid, 40);
    build_pkcs7(token, 50);
    aes128_cbc_encrypt(kDf19, ivDf19, token, 64, p + 2);
}
[/code]

Хеш [icode]0x04[/icode] и hwid в приветствии обязаны совпадать. Именно на этом палились сборки, которые правили только [icode]0x04[/icode]: хеш не сходился с приветствием, и сервер закрывал вход.

[size=3][b]CEF[/b][/size]

Внутри расшифрованного [icode]DF 63[/icode] встречаются ещё [icode]FC 0E[/icode], [icode]FC 10[/icode] и [icode]D2 8C[/icode]. Это CEF, формат такой:

[code]
FC 0E | u32 LE player | u16 LE длина имени | имя | u16 LE заявленная длина | msgpack
D2 8C | u32 LE player | u16 LE длина имени | имя | u16 LE заявленная длина | msgpack
FC 10 | u16 LE длина отправителя | отправитель | u16 LE длина имени | имя | u16 LE заявленная длина | msgpack
[/code]

Заявленная длина бывает трёх видов: полная длина сообщения, длина остатка и просто мусор, когда нагрузка начинается сразу с msgpack. Все три разобраны, граница проверяется точно, обрезанный конверт не читается наполовину. Строки игры идут в cp1251, msgpack — старшим байтом вперёд.

[size=3][b]Спуфер[/b][/size]

Плагин подменяет пять типов личности прямо в буфере внутреннего пакета. Длины и заголовок не меняются, поэтому размер провода остаётся прежним. Перед правкой кадр расшифровывается, после — собирается заново с теми же длинами, перешифровывается внутренним ключом и внешним слоем, внешний IV каждый раз новый.

Профиль создаётся один раз в [icode]amazing_spoof.json[/icode] и потом переиспользуется. У каждого поля свой генератор: GUID с правильным вариантом, CPU ID с сохранением вендорной половины, PCI и HID — заменой [icode]VEN_/DEV_/SUBSYS_/REV_[/icode] и [icode]VID_/PID_[/icode] в исходной строке, модели CPU/GPU/ОС из списка, серийники и хеши из hex. При старте всё сверяется по длине, формату и отличию от настоящего. Файл с чужой схемой удаляется, тип перегенерируется. Запись атомарная, через временный файл и [icode]MoveFileExW[/icode].

Хеш [icode]0x04[/icode] не случайный:

[code]
hwid = lower_hex(SHA1(uuid + cpuid + pnp_device))
[/code]

[icode]uuid[/icode], [icode]cpuid[/icode] и [icode]pnp_device[/icode] — первые три поля [icode]0x00[/icode], после подмены они уже подставные. Тот же hwid идёт в приветствие.

Хеш [icode]0x09[/icode] (32 символа) и оба поля [icode]0x0F[/icode] остаются случайными: из видимых полей они не выводятся. Перебрал md5, sha1 и sha256 по одной, двум, трём и четырём комбинациям, в разных регистрах и с разными разделителями — совпадений нет. Эталон тоже генерирует их случайно.

Строковый hello ([icode]DF 63[/icode] с десятичными цифрами) не спуфится, он уходит раньше и открытым. Приветственный токен [icode]DF 19[/icode] правится, но только когда рядом с DLL лежит [icode]df19.ini[/icode] с парой.

[size=3][b]Как проверялось[/b][/size]

Криптопримитивы сверены векторами FIPS-197 C.1/C.3, FIPS-180 и RFC 4231. Исходящий путь HMAC/AES-256 сверен вектором от сторонней реализации на .NET и калибровкой по живому кадру с перебором nonce.

Офлайн-харнесс проходит десять тестов: CBC+PKCS#7 круговым прогоном, сохранение длины и заголовка у всех пяти типов, отличие каждого поля, обязательный [icode]empty[/icode] у [icode]0x0D[/icode], кадры [icode]0x0F[/icode] и [icode]0x04[/icode] с нагрузкой, кратной 16, вендорная половина CPUID, эталон SHA1, совпадение хеша [icode]0x04[/icode] с расчётом, нижний регистр дайджеста, полный круг [icode]DF 19[/icode] с проверкой префикса и обоих маркеров.

[code]
aes128 ok
aes256 ok
sha1 ok
sha256 ok
hmac ok
pattern ok
msgpack ok
inner4e ok
inner4e16 ok
inner19 ok
failures: 0
[/code]

На живой сессии 12.12 в 03:58 приветствие расшифровалось, hwid заменён на [icode]7bb5dfe2...ae64[/icode], пакеты [icode]0x00/0x04/0x09/0x0D/0x0F[/icode] заменены, hwid в [icode]0x04[/icode] и в [icode]DF 19[/icode] совпал, сервер принял вход, падений нет. Реальный кадр [icode]DF 19[/icode] расшифровывается до 50 байт и перешифровывается в тот же шифртекст байт в байт. У вас hwid будет свой, он считается из вашего профиля.

Локатор сессионного ключа адресов и хэша сборки не содержит. Объект ищется тремя путями: стаб ленивой инициализации [icode]cmp [guard], -1[/icode] с [icode]mov ecx, imm32[/icode] рядом, побайтовый скан [icode].text[/icode] по любому dword, который указывает на объект с отпечатком класса ([icode]1.0f[/icode], [icode]7[/icode] на [icode]+0x18[/icode], [icode]8[/icode] на [icode]+0x1C[/icode]), и скан [icode].data[/icode] по самому отпечатку. Кандидат принимается только после пробной расшифровки кадра. Смещение ключа [icode]0xF6[/icode], байт готовности [icode]+0x106[/icode] и метка ротации [icode]+0x108[/icode] — это раскладка класса, при сдвиге её ловит скан окна.

[size=3][b]Сборка и запуск[/b][/size]

[code]
cmake -S . -B build -G "Visual Studio 18 2026" -A Win32
cmake --build build --config Release
[/code]

Нужны CMake 3.21+ и x86-тулчейн VS. Результат — [icode]bin\amazing_rp_logger.dll[/icode], Win32, [icode]/MT[/icode], [icode]/W4[/icode], без предупреждений.

Инжектить вручную в процесс игры, файлы в папку игры класть не нужно. [icode]df19.ini[/icode] лежит рядом с DLL в [icode]bin[/icode], там пара от 12.12. Автоинжект выключен: на этой сборке он иногда роняет клиент на старте, ручной запуск стабильнее.

В консоли должно быть:

[code]
[self-test] aes128 ok, aes256 ok, sha1 ok, sha256 ok, hmac ok, pattern ok, msgpack ok, inner4e ok, inner4e16 ok, inner19 ok
[spoof] identity store: C:\...\amazing_spoof.json
[bootstrap] aggmain.asi at ..., azmp.dll at ...
[session] N magic static candidate object(s) located ...
[observer] RakClient at ..., plugin registered
[session] key locked (incoming frame): singleton ..., buffer ..., offset 0xF6, key ...
[spoof] SEND ORIGINAL ...
[spoof] SEND REPLACEMENT ...
[/code]

Плагин пишет на диск только [icode]amazing_spoof.json[/icode]. Удалите его, чтобы получить новый отпечаток.

[size=3][b]Ограничения[/b][/size]

[list=1]
[*]Версия [icode]aggmain.asi[/icode] не важна, цель ищется сигнатурами и подтверждается криптографией. Абсолютных адресов в коде нет, только RVA и база модуля.
[*][icode]223[/icode] hello не спуфится. Приветственный токен [icode]DF 19[/icode] правится только с [icode]df19.ini[/icode].
[*]Хеш [icode]0x09[/icode] и поля [icode]0x0F[/icode] случайны.
[*]Спуфер рассчитан на сервер, который проверяет согласованность полей, а не на античит с динамической проверкой железа.
[*][icode]aggmain.asi[/icode] и [icode]azmp.dll[/icode] выгружаются при реконнекте, хукам нужен сторож и повторная установка.
[/list]

Если разработчики снова провернут ключи, процедура та же: хук на пять байт входа расписания [icode]0xC5E00[/icode], фильтр по длине 16, забрать [icode][ebp+0xC][/icode] и [icode][ebp+0x10][/icode], обновить две пары. Обёртка [icode]0xC5770[/icode] даёт IV и открытый текст. Форматы при этом не трогаются, они не менялись ни разу.

Репозиторий: https://github.com/pnwjdw/Amazing-Spoofer-And-Decrypted-Packets

Забирайте, пока пара актуальна. Целую.
