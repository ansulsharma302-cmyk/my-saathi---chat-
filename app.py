
@app.post('/profile-photo')
def profile_photo_upload():
 u=me()
 if not u or u['admin'] or u['verified']: abort(403)

 # Gallery या Camera में से चुनी गई फोटो लें
 f=request.files.get('profile_photo')
 if not f or not f.filename:
  f=request.files.get('camera_photo')

 if not f or not f.filename:
  abort(400,description='कृपया Gallery या Camera से फोटो चुनें।')

 raw=f.read(5*1024*1024+1)
 if not raw or len(raw)>5*1024*1024:
  abort(400,description='फोटो 5 MB से छोटी होनी चाहिए।')

 try:
  im=Image.open(BytesIO(raw))
  if im.format not in ('JPEG','PNG') or im.width*im.height>16000000:
   abort(400,description='केवल JPG या PNG फोटो अपलोड करें।')
  im.load()
  im.thumbnail((1200,1200))
  im=im.convert('RGB')
  out=BytesIO()
  im.save(out,format='JPEG',quality=85)
 except (UnidentifiedImageError,OSError,ValueError,Image.DecompressionBombError):
  abort(400,description='फोटो सही नहीं है। दूसरी फोटो चुनें।')

 db().execute(
  "INSERT INTO profile_photos(uid,image) VALUES(?,?) ON CONFLICT(uid) DO UPDATE SET image=excluded.image,updated=CURRENT_TIMESTAMP",
  (u['id'],out.getvalue())
 )
 db().execute("UPDATE users SET verified=0 WHERE id=? AND admin=0",(u['id'],))
 db().execute("UPDATE selfies SET status='rejected',image=NULL WHERE uid=? AND status='approved'",(u['id'],))
 db().commit()
 return redirect('/')
