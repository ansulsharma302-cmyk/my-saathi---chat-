# Saathi Chat — अपडेट निर्देश (Hindi)

## इस पैकेज में
- `app.py` — नवीनतम Mine/Settings, Blocklist/Free Unblock, Wallet, Earnings, Video Call, Live/Private Live, Live Gifts और Live Chat backend के साथ Admin Gender Lock अपडेट।
- `templates/page.html` — मुख्य पेज, प्रोफाइल, Admin Panel और कैमरा-सेल्फी UI।
- `templates/live.html` — Live/Private Live, viewer tokens, comments और gifts।
- `templates/call.html`, `wallet.html`, `earnings.html`, `withdrawals.html` — मौजूदा संबंधित पेज।
- `requirements.txt` — Python dependencies।

## GitHub पर अपडेट
1. ZIP को extract करें।
2. GitHub repository में `app.py` को replace करें।
3. `templates` folder के अंदर दी गई सभी HTML फाइलें उसी नाम से upload/replace करें।
4. `requirements.txt` को भी replace करें।
5. Commit changes करें। Render पर GitHub deploy पूरा होने दें।

## जरूरी सुरक्षा
- पुरानी database tables या records delete/reset न करें।
- `DATABASE_URL`, `SECRET_KEY`, Razorpay, Resend और अन्य Render Environment Variables को न बदलें।
- `gender_locked` कॉलम startup पर सुरक्षित रूप से add होता है; existing users/data delete नहीं होते।
- Admin पुराने users के लिए Male/Female चुनकर lock कर सकता है। Approve Selfie से पहले gender lock जरूरी है।
- Selfie input में `capture="user"` front camera का अनुरोध करता है और gallery वाला अलग upload विकल्प हटाता है। Browser/device इस attribute को पूरी तरह enforce नहीं करते; यह cryptographic liveness check नहीं है।

## Upload से पहले
पहले GitHub में वर्तमान files का backup रखें। कोई भी पुरानी file/database manually delete न करें।
