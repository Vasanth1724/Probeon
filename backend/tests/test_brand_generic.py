from app.services import brand_check, tranco_service


def setup_function():
    tranco_service._TOP.clear()
    tranco_service._TOP.update({"admin.ch": 900, "paypal.com": 50, "amazon.com": 10, "support.com": 2000})
    brand_check._ready = False


def test_generic_word_is_not_a_brand():
    assert brand_check.find_impersonation("https://admin.mycompany-example.com/panel") is None
    assert brand_check.find_impersonation("https://support.some-small-shop.xyz") is None


def test_real_brands_still_detected():
    assert brand_check.find_impersonation("https://paypal.com.account-verify.xyz")["brand"] == "paypal.com"
    assert brand_check.find_impersonation("https://paypa1.com")["type"] == "typosquat"
