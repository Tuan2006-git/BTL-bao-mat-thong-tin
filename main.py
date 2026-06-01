# File: main.py

import os

import streamlit as st

import tempfile

import pandas as pd



from src.crypto_engine import send_report, receive_report, sha256_bytes

from src.serializer import save_package, load_package

from src.benchmark import run_benchmark



st.set_page_config(

    page_title="DNU Financial Security System",

    page_icon="🔒",

    layout="centered"

)



st.title("🔒 Hệ Thống Bảo Mật Báo Cáo Tài Chính - Đại học Đại Nam")

st.write("Ứng dụng nén dữ liệu (`gzip`) và mã hóa xác thực (`AES-256-GCM`) dựa trên Mật khẩu.")



tab1, tab2 = st.tabs(["🚀 Demo Mã Hóa & Giải Mã", "📊 Đo Lường Hiệu Năng (Benchmark)"])



# ──────────────────────────────────────────────────────────────────────────────

# TAB 1: DEMO MÃ HÓA & GIẢI MÃ

# ──────────────────────────────────────────────────────────────────────────────

with tab1:

    st.header("1. Phía Người Gửi (Sender)")

   

    uploaded_file = st.file_uploader(

        "👉 Bước 1: Chọn hoặc kéo thả file báo cáo tài chính từ máy tính của bạn",

        type=["csv", "xlsx", "txt", "pdf", "docx", "png", "jpg"]

    )

   

    password_sender = st.text_input(

        "👉 Bước 2: Nhập Master Password để mã hóa:",

        value="Dnu@2026_SecurePassword",

        type="password"

    )



    if uploaded_file is not None and password_sender:

        st.success(f"📂 Đã ghi nhận file: **{uploaded_file.name}** ({uploaded_file.size:,} bytes)")

       

        base_tmpdir = tempfile.gettempdir()

        temp_file_path = os.path.join(base_tmpdir, uploaded_file.name)

       

        with open(temp_file_path, "wb") as f:

            f.write(uploaded_file.getbuffer())

       

        pkg = send_report(temp_file_path, password_sender, compression="gzip")

        m = pkg.metadata

       

        st.subheader("📋 Kết quả đóng gói Metadata (JSON)")

        st.json(m.to_json())

       

        enc_path = os.path.join(base_tmpdir, "report_encrypted.sfr")

        save_package(pkg, enc_path)

        loaded_pkg = load_package(enc_path)

       

        st.markdown("---")

        st.header("2. Phía Người Nhận (Receiver)")

       

        password_receiver = st.text_input(

            "👉 Bước 3: Mời bên nhận nhập mật khẩu giải mã:",

            value="",

            type="password",

            key="receiver_pwd"

        )

       

        if st.button("🔓 Thực hiện Giải mã & Giải nén"):

            if not password_receiver:

                st.warning("Vui lòng nhập mật khẩu của người nhận.")

            else:

                try:

                    plain_data, integrity_ok, dec_ms, decomp_ms = receive_report(loaded_pkg, password_receiver)

                   

                    st.balloons()

                    st.success("🎉 GIẢI MÃ VÀ GIẢI NÉN THÀNH CÔNG VỀ FILE GỐC THÀNH CÔNG!")

                   

                    col1, col2 = st.columns(2)

                    with col1:

                        st.metric("Thời gian giải mã (AES-GCM)", f"{dec_ms:.2f} ms")

                        st.metric("Kích thước khôi phục", f"{len(plain_data):,} bytes")

                    with col2:

                        st.metric("Thời gian giải nén (Gzip)", f"{decomp_ms:.2f} ms")

                        st.write(f"**Trạng thái toàn vẹn:** {'✅ Đã xác thực SHA-256 trùng khớp' if integrity_ok else '❌ Lỗi băm SHA-256'}")

                       

                    st.download_button(

                        label="📥 Tải lại file gốc đã khôi phục thành công",

                        data=plain_data,

                        file_name=f"recovered_{uploaded_file.name}",

                        mime="application/octet-stream"

                    )

                except Exception as e:

                    st.error(f"❌ Giải mã thất bại! Sai mật khẩu hoặc dữ liệu đã bị can thiệp trái phép. Chi tiết: {e}")

       

        st.markdown("---")

        st.header("💥 Tấn công thực tế: Kiểm thử phát hiện giả mạo dữ liệu")

        st.write("Hệ thống sẽ tự động phá hoại ngẫu nhiên 1 bit dữ liệu trên bản mã Ciphertext để giả lập hacker tấn công đường truyền mạng.")

       

        if st.button("🚨 Kích hoạt Tấn công thử nghiệm (Tamper Test)"):

            bad_ct = bytearray(pkg.ciphertext)

            bad_ct[max(0, len(bad_ct)//2)] ^= 0xFF

           

            from src.crypto_engine import EncryptedPackage

            bad_pkg = EncryptedPackage(pkg.nonce, bytes(bad_ct), pkg.metadata)

           

            try:

                receive_report(bad_pkg, password_sender)

                st.error("❌ LỖI NGHIÊM TRỌNG: Gói tin bị sửa đổi nhưng hệ thống không phát hiện ra!")

            except Exception as e:

                st.info(f"🛡️ **Hệ thống bảo vệ thành công!**")

                st.code(f"Phát hiện xâm nhập trái phép → Loại lỗi: {type(e).__name__}\nCơ chế AES-GCM đã từ chối cấp khóa do Authentication Tag không trùng khớp.")



# ──────────────────────────────────────────────────────────────────────────────

# TAB 2: BENCHMARK ĐO LƯỜNG HIỆU NĂNG (ĐÃ ĐỒNG BỘ VỚI benchmark.py)

# ──────────────────────────────────────────────────────────────────────────────

with tab2:

    st.header("📊 Đo lường hiệu năng với tệp dung lượng lớn (1MB, 5MB, 10MB)")

    st.write("Hệ thống tự động khởi tạo luồng dữ liệu lớn độc lập để đánh giá tốc độ xử lý phần cứng.")

   

    if st.button("⚡ Chạy Kiểm thử Benchmark Hệ thống"):

        with st.spinner("Đang xử lý tạo file và đo lường tốc độ, vui lòng đợi trong giây lát..."):

            results = run_benchmark([1, 5, 10])

           

            df_data = []

            for res in results:

                # Sử dụng đúng tên thuộc tính đã định nghĩa trong dataclass BenchmarkResult

                df_data.append({

                    "Tên file": res.filename,

                    "Gốc (MB)": f"{res.original_size_mb:.2f}",

                    "Nén (MB)": f"{res.compressed_size_mb:.2f}",

                    "Tỷ lệ nén": f"{res.compression_ratio_pct}%",

                    "Nén (ms)": f"{res.compression_time_ms:.2f}",

                    "Mã hóa (ms)": f"{res.encryption_time_ms:.2f}",

                    "Giải mã (ms)": f"{res.decryption_time_ms:.2f}",

                    "Giải nén (ms)": f"{res.decompression_time_ms:.2f}",

                    "Toàn vẹn": "✅" if res.integrity_ok else "❌"

                })

           

            df = pd.DataFrame(df_data)

            st.success("⚡ Hoàn tất Benchmark thực tế!")

            st.table(df)