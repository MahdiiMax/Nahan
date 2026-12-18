# Nahan 🖼️🔐

**A threshold password manager hidden in plain PNG images.**

![license: MIT](https://img.shields.io/badge/license-MIT-green) ![language: Python](https://img.shields.io/badge/language-Python-yellow)

Nahan is a small, offline Python command-line tool that hides a password across a set of ordinary-looking PNG images. Recovering it takes two things together: any **k** of the **n** images, and the master password for that record. Neither one alone is enough.

## How it works

- The password is encrypted once with a fresh random key `K`.
- `K` is wrapped with a key derived from the record's master password (`K_wrapped = K XOR payload_key`), and only that wrapped value is split with Shamir's Secret Sharing into `n` shares, threshold `k`.
- Every carrier image holds one share, the same encrypted password, and an encrypted header. Folder names are AES-SIV encryptions of `site@username` under a key derived from the system login password.

## License

MIT — see [LICENSE](LICENSE).

---

# نهان  🖼️🔐

**مدیریت رمز عبور آستانه‌ای، پنهان‌شده در عکس‌های معمولی PNG.**

نهان یک ابزار خط‌فرمان کوچک و آفلاین به زبان پایتون است که رمز را در مجموعه‌ای از عکس‌های به ظاهر معمولی PNG پنهان می‌کند. برای بازیابی رمز به دو چیز به طور همزمان نیاز است: هر **k** تا از **n** عکس و پسورد مستر مخصوص همان رکورد. هیچکدام به تنهایی کافی نیست.

## نحوه کار

- رمز یک بار با کلید تصادفی تازه `K` رمز می‌شود.
- `K` با کلیدی مشتق‌شده از پسورد مستر رکورد پوشانده می‌شود (`K_wrapped = K XOR payload_key`) و فقط این مقدار پوشانده‌شده با تقسیم راز شامیر به `n` سهم، با آستانه‌ی `k`، تقسیم می‌گردد.
- هر عکس حامل یک سهم، همان متن رمز‌شده و هدری رمز‌شده را نگه می‌دارد. اسم پوشه‌ها هم AES-SIV از `site@username` با کلیدی مشتق‌شده از پسورد ورود سیستم است.

## مجوز

MIT — فایل [LICENSE](LICENSE).
