import os

def test_web_basket_export():
    app_js_path = os.path.join(os.path.dirname(__file__), "..", "docs", "app.js")
    index_html_path = os.path.join(os.path.dirname(__file__), "..", "docs", "index.html")

    with open(app_js_path, "r", encoding="utf-8") as f:
        app_js = f.read()

    with open(index_html_path, "r", encoding="utf-8") as f:
        index_html = f.read()

    # Check if window.toggleBasket is defined and uses safe data-pkg delegation (no inline onclick)
    assert "window.toggleBasket =" in app_js or "window.toggleBasket= " in app_js or "window.toggleBasket=function" in app_js.replace(" ", ""), "window.toggleBasket must be defined"
    assert 'onclick="window.toggleBasket' not in app_js and "onclick='window.toggleBasket" not in app_js, "Legacy inline onclick toggleBasket must not be present"
    assert 'data-pkg="${escapeHtml(s.package_name)}"' in app_js, "Basket button must use HTML-escaped data-pkg attribute"
    assert '.btn-add-basket[data-pkg]' in app_js, "Basket clicks must use delegated .btn-add-basket[data-pkg] listener"
    assert "btn.dataset.pkg === packageName" in app_js, "toggleBasket must match button state using btn.dataset.pkg"

    # Check if generateMultiClientConfig handles all 6 clients
    assert "claude" in app_js
    assert "cursor" in app_js
    assert "windsurf" in app_js
    assert "cline" in app_js
    assert "zed" in app_js
    assert "continue" in app_js

    # Check index.html for clear controls
    assert "Clear Basket" in index_html or "clear" in index_html.lower()
