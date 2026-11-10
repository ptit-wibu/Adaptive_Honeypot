"""
decoy_web/app.py
Trang Web Thương Mại Điện Tử & Giải Pháp Doanh Nghiệp (NexStore Commercial).
Mục đích: Decoy Web công khai, có giá trị thương mại thật, kích thích Attacker nhắm tới.
"""

from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

# Danh mục sản phẩm mẫu để phục vụ tìm kiếm thông thường
PRODUCTS = [
    {
        "id": 1,
        "name": "Dell PowerEdge R750 Server",
        "description": "2x Intel Xeon Gold 6330, 128GB ECC RAM, 4x 1.92TB Enterprise NVMe",
        "price": "185.000.000 ₫",
        "category": "Server"
    },
    {
        "id": 2,
        "name": "Cisco Catalyst 9300L Switch",
        "description": "48 Ports PoE+, 4x 10G SFP+ Uplink, Network Essentials",
        "price": "72.500.000 ₫",
        "category": "Network"
    },
    {
        "id": 3,
        "name": "ThinkPad P16 Gen 2 Workstation",
        "description": "Core i9-13980HX, 64GB DDR5, RTX 4000 Ada 12GB, 2TB SSD",
        "price": "96.000.000 ₫",
        "category": "Workstation"
    },
    {
        "id": 4,
        "name": "Synology RackStation RS3621xs+",
        "description": "12-Bay Storage Server, Intel Xeon D-1541, 16GB ECC DDR4",
        "price": "112.000.000 ₫",
        "category": "Storage"
    }
]

@app.route("/")
def index():
    """Trang chủ website thương mại NexStore."""
    return render_template("index.html")

# 1. API Tìm kiếm sản phẩm thông thường (Web thật)
@app.route("/api/v1/products/search", methods=["GET"])
def search_products():
    q = request.args.get("q", "").strip().lower()
    if not q:
        return jsonify({"products": PRODUCTS}), 200

    results = [
        p for p in PRODUCTS
        if q in p["name"].lower() or q in p["description"].lower() or q in p["category"].lower()
    ]
    return jsonify({"query": q, "total": len(results), "products": results}), 200

# 2. API Đăng nhập Portal Quản trị & Đối tác (Web thật)
@app.route("/api/v1/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json(silent=True) or {}
    user = data.get("username", "")
    pwd = data.get("password", "")

    # Mặc định web thật chỉ chấp nhận thông tin hợp lệ
    if user == "admin_nexstore" and pwd == "P@ssw0rdNexStore2026!":
        return jsonify({
            "status": "success",
            "message": "Đăng nhập thành công!",
            "token": "eyJh...commercial-session-token"
        }), 200

    return jsonify({"status": "error", "message": "Tài khoản hoặc mật khẩu không chính xác."}), 401

# 3. API Tải lên chứng từ hợp đồng/hóa đơn (Web thật)
@app.route("/api/v1/documents/upload", methods=["POST"])
def upload_document():
    if "document" not in request.files:
        return jsonify({"status": "error", "message": "Vui lòng chọn tệp tin chứng từ."}), 400

    uploaded_file = request.files["document"]
    order_id = request.form.get("order_id", "GENERAL")

    return jsonify({
        "status": "success",
        "order_id": order_id,
        "file_name": uploaded_file.filename,
        "file_path": f"/uploads/documents/{uploaded_file.filename}",
        "message": "Chứng từ hợp đồng đã được tiếp nhận và mã hóa lưu trữ."
    }), 200

# 4. API Danh mục sản phẩm công khai
@app.route("/api/v1/products", methods=["GET"])
def list_products():
    return jsonify({"products": PRODUCTS}), 200

if __name__ == "__main__":
    print("=" * 60)
    print("  NEXSTORE COMMERCIAL B2B PLATFORM: http://127.0.0.1:5000")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5000, debug=True)
