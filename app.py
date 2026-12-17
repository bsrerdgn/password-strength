import hashlib
import math
import string
import requests
import streamlit as st

def calculate_entropy(password: str) -> float:
    """Şifrenin karakter havuzuna göre entropisini (bit cinsinden) hesaplar."""
    pool_size = 0
    if any(c in string.ascii_lowercase for c in password):
        pool_size += 26
    if any(c in string.ascii_uppercase for c in password):
        pool_size += 26
    if any(c in string.digits for c in password):
        pool_size += 10
    if any(c in string.punctuation for c in password):
        pool_size += len(string.punctuation)

    if pool_size == 0:
        return 0.0
    return len(password) * math.log2(pool_size)

def check_pwned_api(password: str) -> int:
    """
    k-anonymity yöntemi ile şifrenin Have I Been Pwned veri tabanında
    sızdırılıp sızdırılmadığını kontrol eder.
    Şifre açık olarak gönderilmez; sadece SHA-1 hash'inin ilk 5 karakteri gönderilir.
    """
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    response = requests.get(url, timeout=5)
    response.raise_for_status()

    for line in response.text.splitlines():
        hash_suffix, count = line.split(":")
        if hash_suffix == suffix:
            return int(count)
    return 0

def strength_label(entropy: float):
    if entropy < 28:
        return "Çok Zayıf", "red", 0.2
    elif entropy < 36:
        return "Zayıf", "orange", 0.4
    elif entropy < 60:
        return "Orta", "blue", 0.65
    elif entropy < 100:
        return "Güçlü", "green", 0.85
    else:
        return "Çok Güçlü", "green", 1.0

# --- Arayüz (Streamlit) ---
st.set_page_config(page_title="Şifre Güç Ölçer & Sızıntı Kontrol", page_icon="🔐")

st.title("🔐 Şifre Güç Ölçer ve Sızıntı Kontrol Aracı")
st.caption("k-Anonymity (SHA-1) protokolü ile şifreniz dışarıya açık gönderilmeden kontrol edilir.")

password = st.text_input("Test etmek istediğiniz şifreyi girin:", type="password")

if st.button("Analiz Et", type="primary"):
    if not password:
        st.warning("Lütfen bir şifre girin.")
    else:
        entropy = calculate_entropy(password)
        label, color, progress = strength_label(entropy)

        st.subheader("1. Entropi ve Güç Analizi")
        st.progress(progress)
        st.markdown(f"**Güç Seviyesi:** :{color}[{label}]  |  **Entropi:** `{entropy:.2f} bit`")

        # İyileştirme önerileri
        tips = []
        if len(password) < 12:
            tips.append("En az 12 karakter kullanın.")
        if not any(c.isupper() for c in password):
            tips.append("En az bir büyük harf ekleyin.")
        if not any(c.isdigit() for c in password):
            tips.append("Rakam ekleyin.")
        if not any(c in string.punctuation for c in password):
            tips.append("Özel karakter (!, @, #, $ vb.) ekleyin.")

        if tips:
            st.info("**Öneriler:**\n- " + "\n- ".join(tips))

        st.subheader("2. Veri Sızıntısı Kontrolü (Have I Been Pwned)")
        try:
            with st.spinner("Sızıntı veri tabanı k-anonymity ile sorgulanıyor..."):
                leak_count = check_pwned_api(password)
            if leak_count > 0:
                st.error(f"🚨 Bu şifre daha önce bilinen veri sızıntılarında **{leak_count:,}** kez görülmüş! Kesinlikle kullanmayın.")
            else:
                st.success("✅ Bu şifre bilinen veri sızıntılarında bulunamadı.")
        except requests.RequestException:
            st.warning("API bağlantısı kurulamadı. İnternet bağlantınızı kontrol edin.")