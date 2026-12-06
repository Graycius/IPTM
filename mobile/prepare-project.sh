#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p app/src/main/java/it/iptm/mobile app/src/main/res/drawable app/src/main/res/values tests/it/iptm/mobile
cat > settings.gradle <<'EOF'
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS); repositories { google(); mavenCentral() } }
rootProject.name = 'IPTM Android'
include ':app'
EOF
cat > build.gradle <<'EOF'
plugins { id 'com.android.application' version '8.7.3' apply false }
EOF
cat > app/build.gradle <<'EOF'
plugins { id 'com.android.application' }
android {
 namespace 'it.iptm.mobile'
 compileSdk 35
 defaultConfig {
  applicationId 'it.iptm.mobile'
  minSdk 26
  targetSdk 35
  versionCode 2
  versionName '1.0.1'
 }
 compileOptions {
  sourceCompatibility JavaVersion.VERSION_17
  targetCompatibility JavaVersion.VERSION_17
 }
}
EOF
cat > app/src/main/AndroidManifest.xml <<'EOF'
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
 <uses-permission android:name="android.permission.INTERNET"/>
 <application android:label="IPTM" android:icon="@drawable/ic_iptm" android:theme="@style/AppTheme" android:allowBackup="false" android:usesCleartextTraffic="true" android:supportsRtl="true">
  <activity android:name=".MainActivity" android:exported="true" android:configChanges="orientation|screenSize|keyboardHidden" android:windowSoftInputMode="adjustResize">
   <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>
  </activity>
 </application>
</manifest>
EOF
cat > app/src/main/res/values/styles.xml <<'EOF'
<resources>
 <style name="AppTheme" parent="android:style/Theme.Material.Light.NoActionBar">
  <item name="android:fontFamily">sans</item>
  <item name="android:colorAccent">#146D65</item>
  <item name="android:statusBarColor">#142C38</item>
  <item name="android:navigationBarColor">#142C38</item>
  <item name="android:windowLightStatusBar">false</item>
 </style>
</resources>
EOF
cat > app/src/main/res/drawable/ic_iptm.xml <<'EOF'
<vector xmlns:android="http://schemas.android.com/apk/res/android" android:width="48dp" android:height="48dp" android:viewportWidth="48" android:viewportHeight="48">
 <path android:fillColor="#142C38" android:pathData="M0,0h48v48h-48z"/>
 <path android:fillColor="#41C7AD" android:pathData="M24,5 L40,12 L38,28 Q35,38 24,43 Q13,38 10,28 L8,12 Z"/>
 <path android:fillColor="#142C38" android:pathData="M13,22h22v4h-22z M17,16h4v16h-4z M27,16h4v16h-4z"/>
</vector>
EOF
cat > app/src/main/java/it/iptm/mobile/ServerAddress.java <<'EOF'
package it.iptm.mobile;
import java.net.URI;
import java.util.Locale;
final class ServerAddress {
 static URI parse(String input) {
  String s=input.trim();
  if(!s.contains("://")) s="http://"+s;
  URI u=URI.create(s);
  String scheme=u.getScheme();
  if(!("http".equalsIgnoreCase(scheme)||"https".equalsIgnoreCase(scheme))||u.getHost()==null||u.getRawUserInfo()!=null||u.getRawFragment()!=null||u.getRawQuery()!=null||u.getPort() < -1||u.getPort()==0||u.getPort()>65535) throw new IllegalArgumentException("Indirizzo non valido");
  String path=u.getRawPath();
  if(path==null||path.isEmpty()||path.endsWith("/")) s+=(path==null||path.isEmpty()?"/":"")+"iptables-manager.php";
  return URI.create(s).normalize();
 }
 static int port(URI u){return u.getPort()!=-1?u.getPort():("https".equalsIgnoreCase(u.getScheme())?443:80);}
 static boolean sameOrigin(URI base,String candidate){
  try{URI u=URI.create(candidate);return base!=null&&u.getHost()!=null&&u.getRawUserInfo()==null&&base.getScheme().equalsIgnoreCase(u.getScheme())&&base.getHost().equalsIgnoreCase(u.getHost())&&port(base)==port(u);}catch(RuntimeException e){return false;}
 }
 static boolean cleartext(URI u){return "http".equals(u.getScheme().toLowerCase(Locale.ROOT));}
}
EOF
cat > tests/it/iptm/mobile/ServerAddressTest.java <<'EOF'
package it.iptm.mobile;
import java.net.URI;
public class ServerAddressTest {
 static void check(boolean b){if(!b)throw new AssertionError();}
 static void reject(String s){try{ServerAddress.parse(s);throw new AssertionError(s);}catch(IllegalArgumentException expected){}}
 public static void main(String[] args){
  URI u=ServerAddress.parse("192.168.1.1:8080");
  check(u.toString().equals("http://192.168.1.1:8080/iptables-manager.php"));
  check(ServerAddress.parse("https://iptm.example.net/admin/").toString().equals("https://iptm.example.net/admin/iptables-manager.php"));
  check(ServerAddress.sameOrigin(u,"http://192.168.1.1:8080/test"));
  check(!ServerAddress.sameOrigin(u,"http://192.168.1.1:8081/test"));
  check(!ServerAddress.sameOrigin(u,"https://192.168.1.1:8080/test"));
  check(!ServerAddress.sameOrigin(u,"http://192.168.1.1.evil.example:8080/test"));
  check(!ServerAddress.sameOrigin(u,"http://a@192.168.1.1:8080/test"));
  check(!ServerAddress.sameOrigin(u,"file:///etc/passwd"));
  check(ServerAddress.sameOrigin(URI.create("https://IPTM.example"),"https://iptm.example:443/a"));
  check(ServerAddress.parse("http://[fd00::1]:8080/").getPort()==8080);
  reject("ftp://host");reject("http://user:pass@host");reject("http://host/?x=1");reject("http://host/#x");reject("http://host:99999");reject("http://host:0");reject("http://");reject("javascript:alert(1)");
  System.out.println("18 controlli indirizzi e origine superati");
 }
}
EOF
cat > app/src/main/java/it/iptm/mobile/CredentialVault.java <<'EOF'
package it.iptm.mobile;
import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
final class CredentialVault {
 private static final String ALIAS="iptm.mobile.login.v1";
 private final SharedPreferences prefs;
 CredentialVault(Context context){prefs=context.getSharedPreferences("iptm_login_vault",Context.MODE_PRIVATE);}
 private KeyStore store() throws Exception {KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);return ks;}
 private SecretKey key(boolean create) throws Exception {
  KeyStore ks=store();if(ks.containsAlias(ALIAS))return (SecretKey)ks.getKey(ALIAS,null);
  if(!create)throw new IllegalStateException("Missing key");
  KeyGenerator kg=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
  kg.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT).setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setRandomizedEncryptionRequired(true).build());
  return kg.generateKey();
 }
 boolean has(){return prefs.contains("ciphertext");}
 void save(String gateway,String user,String password) throws Exception {
  if(user.isEmpty()||password.isEmpty()||user.length()>256||password.length()>4096)throw new IllegalArgumentException("Invalid credentials");
  Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key(true));cipher.updateAAD(gateway.getBytes(StandardCharsets.UTF_8));
  JSONObject payload=new JSONObject();payload.put("user",user);payload.put("password",password);
  byte[] encrypted=cipher.doFinal(payload.toString().getBytes(StandardCharsets.UTF_8));
  if(!prefs.edit().putString("iv",Base64.encodeToString(cipher.getIV(),Base64.NO_WRAP)).putString("ciphertext",Base64.encodeToString(encrypted,Base64.NO_WRAP)).commit())throw new IllegalStateException("Write failed");
 }
 JSONObject load(String gateway) throws Exception {
  if(!has())throw new IllegalStateException("Missing login");
  Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,Base64.decode(prefs.getString("iv",""),Base64.NO_WRAP)));cipher.updateAAD(gateway.getBytes(StandardCharsets.UTF_8));
  return new JSONObject(new String(cipher.doFinal(Base64.decode(prefs.getString("ciphertext",""),Base64.NO_WRAP)),StandardCharsets.UTF_8));
 }
 void clear() throws Exception {
  KeyStore ks=store();if(ks.containsAlias(ALIAS))ks.deleteEntry(ALIAS);
  if(!prefs.edit().clear().commit())throw new IllegalStateException("Clear failed");
 }
}
EOF
cat > app/src/main/java/it/iptm/mobile/MainActivity.java <<'EOF'
package it.iptm.mobile;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.webkit.*;
import android.widget.*;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
 private static final int PICK_UPLOAD=101,PICK_DOWNLOAD=102;
 private static final long MAX_DOWNLOAD=512L*1024*1024;
 private static final int NAVY=Color.rgb(20,44,56);
 private LinearLayout root,content;
 private TextView status;
 private ProgressBar progress;
 private WebView web;
 private URI server;
 private ValueCallback<Uri[]> upload;
 private String pendingDownload;
 private final ExecutorService io=Executors.newSingleThreadExecutor();
 private boolean destroyed;
 private CredentialVault vault;
 @Override public void onCreate(Bundle state){
  super.onCreate(state);
  vault=new CredentialVault(this);
  root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setBackgroundColor(Color.WHITE);
  root.setOnApplyWindowInsetsListener((v,insets)->{
   if(android.os.Build.VERSION.SDK_INT>=30){
    android.graphics.Insets i=insets.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());
    android.graphics.Insets ime=insets.getInsets(WindowInsets.Type.ime());
    v.setPadding(i.left,i.top,i.right,Math.max(i.bottom,ime.bottom));
   }else v.setPadding(insets.getSystemWindowInsetLeft(),insets.getSystemWindowInsetTop(),insets.getSystemWindowInsetRight(),insets.getSystemWindowInsetBottom());
   return insets;
  });
  LinearLayout bar=new LinearLayout(this);bar.setGravity(Gravity.CENTER_VERTICAL);bar.setBackgroundColor(NAVY);
  TextView title=new TextView(this);title.setText("IPTM");title.setTextSize(20);title.setTextColor(Color.WHITE);title.setPadding(dp(12),0,0,0);title.setGravity(Gravity.CENTER_VERTICAL);
  bar.addView(title,new LinearLayout.LayoutParams(0,dp(54),1));
  bar.addView(button("Home",()->{if(web!=null)web.loadUrl(server.toString());}));
  bar.addView(button("Ricarica",()->{if(web!=null)web.reload();}));
  bar.addView(button("Menu",this::menu));root.addView(bar);
  status=new TextView(this);status.setTextColor(NAVY);status.setPadding(dp(12),dp(6),dp(12),dp(6));root.addView(status);
  progress=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);progress.setMax(100);progress.setVisibility(View.GONE);root.addView(progress,new LinearLayout.LayoutParams(-1,dp(3)));
  content=new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);root.addView(content,new LinearLayout.LayoutParams(-1,0,1));
  setContentView(root);root.requestApplyInsets();
  String saved=getPreferences(MODE_PRIVATE).getString("server","");
  if(!saved.isEmpty()){try{server=ServerAddress.parse(saved);openConsole();return;}catch(RuntimeException ignored){}}
  setup();
 }
 private int dp(int d){return Math.round(d*getResources().getDisplayMetrics().density);}
 private Button button(String text,Runnable action){Button b=new Button(this);b.setText(text);b.setAllCaps(false);b.setMinWidth(0);b.setMinimumWidth(0);b.setOnClickListener(v->action.run());return b;}
 private void toast(String text){if(!destroyed)Toast.makeText(this,text,Toast.LENGTH_LONG).show();}
 private void setup(){
  status.setText("Configurazione connessione");content.removeAllViews();
  ScrollView scroll=new ScrollView(this);LinearLayout panel=new LinearLayout(this);panel.setOrientation(LinearLayout.VERTICAL);panel.setPadding(dp(22),dp(26),dp(22),dp(22));scroll.addView(panel);content.addView(scroll);
  TextView title=new TextView(this);title.setText("Collega il gateway");title.setTextSize(25);title.setTextColor(NAVY);panel.addView(title);
  TextView desc=new TextView(this);desc.setText("Inserisci l'indirizzo della console IPTM. Usa la rete di amministrazione o un tunnel WireGuard fidato. Non esporre la console HTTP a Internet.");desc.setPadding(0,dp(12),0,dp(12));panel.addView(desc);
  EditText url=new EditText(this);url.setSingleLine(true);url.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_URI);url.setHint("http://192.168.1.1:8080/iptables-manager.php");url.setContentDescription("Indirizzo del server IPTM");
  if(server!=null)url.setText(server.toString());panel.addView(url);
  panel.addView(button("Connetti",()->{
   try{URI next=ServerAddress.parse(url.getText().toString());
    if(ServerAddress.cleartext(next))new AlertDialog.Builder(this).setTitle("Connessione HTTP non cifrata").setMessage("Credenziali e configurazioni possono essere intercettate. Continua solo su LAN di amministrazione fidata o tramite VPN protetta.").setNegativeButton("Annulla",null).setPositiveButton("Connetti",(d,w)->connect(next)).show();
    else connect(next);
   }catch(RuntimeException e){url.setError("Indirizzo non valido. Usa HTTP o HTTPS senza credenziali.");}
  }));
 }
 private void connect(URI next){
  boolean changed=server!=null&&!ServerAddress.sameOrigin(server,next.toString());
  if(server!=null&&!server.toString().equals(next.toString())&&vault.has()){
   try{vault.clear();}catch(Exception e){toast("Impossibile rimuovere le credenziali precedenti. Cambio server annullato.");return;}
  }
  disposeWeb();server=next;getPreferences(MODE_PRIVATE).edit().putString("server",next.toString()).apply();
  if(changed)clearSession(this::openConsole);else openConsole();
 }
 private void disposeWeb(){
  if(upload!=null){upload.onReceiveValue(null);upload=null;}
  pendingDownload=null;
  if(web!=null){web.stopLoading();content.removeView(web);web.destroy();web=null;}
 }
 private void clearSession(Runnable after){
  WebStorage.getInstance().deleteAllData();
  CookieManager.getInstance().removeAllCookies(removed->{CookieManager.getInstance().flush();if(!destroyed)after.run();});
 }
 private void openConsole(){
  if(destroyed||server==null)return;
  content.removeAllViews();status.setText((ServerAddress.cleartext(server)?"HTTP • ":"HTTPS • ")+server.getHost()+":"+ServerAddress.port(server));
  final URI allowed=server;
  web=new WebView(this);WebView.setWebContentsDebuggingEnabled(false);
  WebSettings settings=web.getSettings();settings.setJavaScriptEnabled(true);settings.setDomStorageEnabled(true);
  settings.setAllowFileAccess(false);settings.setAllowContentAccess(false);settings.setAllowFileAccessFromFileURLs(false);settings.setAllowUniversalAccessFromFileURLs(false);
  settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);settings.setSupportMultipleWindows(false);settings.setJavaScriptCanOpenWindowsAutomatically(false);settings.setSaveFormData(false);settings.setSafeBrowsingEnabled(true);
  settings.setBuiltInZoomControls(true);settings.setDisplayZoomControls(false);
  CookieManager cookies=CookieManager.getInstance();cookies.setAcceptCookie(true);cookies.setAcceptThirdPartyCookies(web,false);
  web.setWebViewClient(new WebViewClient(){
   @Override public boolean shouldOverrideUrlLoading(WebView v,WebResourceRequest r){return block(r.getUrl().toString(),allowed);}
   @Override public boolean shouldOverrideUrlLoading(WebView v,String url){return block(url,allowed);}
   @Override public WebResourceResponse shouldInterceptRequest(WebView v,WebResourceRequest r){
    String u=r.getUrl().toString();
    if((u.startsWith("http:")||u.startsWith("https:"))&&!ServerAddress.sameOrigin(allowed,u))return new WebResourceResponse("text/plain","UTF-8",403,"Blocked",Collections.emptyMap(),new ByteArrayInputStream(new byte[0]));
    return null;
   }
   @Override public void onReceivedSslError(WebView v,SslErrorHandler h,SslError e){h.cancel();toast("Certificato TLS non valido. Connessione rifiutata.");}
   @Override public void onReceivedError(WebView v,WebResourceRequest r,WebResourceError e){if(r.isForMainFrame())toast("Gateway non raggiungibile. Verifica rete, VPN e indirizzo.");}
   @Override public boolean onRenderProcessGone(WebView v,RenderProcessGoneDetail d){disposeWeb();setup();toast("Console interrotta. Riconnetti il gateway.");return true;}
  });
  web.setWebChromeClient(new WebChromeClient(){
   @Override public void onProgressChanged(WebView v,int p){progress.setProgress(p);progress.setVisibility(p<100?View.VISIBLE:View.GONE);}
   @Override public boolean onShowFileChooser(WebView v,ValueCallback<Uri[]> callback,FileChooserParams params){
    if(upload!=null)upload.onReceiveValue(null);upload=callback;
    Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);i.addCategory(Intent.CATEGORY_OPENABLE);i.setType("*/*");
    String[] types=params.getAcceptTypes();if(types!=null&&types.length==1&&types[0].contains("/")&&!types[0].contains(","))i.setType(types[0]);
    try{startActivityForResult(i,PICK_UPLOAD);}catch(RuntimeException e){upload.onReceiveValue(null);upload=null;toast("Selettore file non disponibile.");}
    return true;
   }
   @Override public void onPermissionRequest(PermissionRequest r){r.deny();}
   @Override public void onGeolocationPermissionsShowPrompt(String origin,GeolocationPermissions.Callback callback){callback.invoke(origin,false,false);}
  });
  web.setDownloadListener((url,userAgent,disposition,mime,length)->requestDownload(url,disposition,mime));
  content.addView(web,new LinearLayout.LayoutParams(-1,-1));web.loadUrl(allowed.toString());
 }
 private boolean block(String url,URI allowed){if(ServerAddress.sameOrigin(allowed,url))return false;toast("Navigazione esterna bloccata.");return true;}
 private void menu(){
  String[] items={"Indietro nella console","Modifica server","Cancella sessione locale","Memorizza credenziali","Compila accesso","Elimina credenziali","Informazioni"};
  new AlertDialog.Builder(this).setTitle("IPTM").setItems(items,(d,w)->{
   if(w==0){if(web!=null&&web.canGoBack())web.goBack();}
   else if(w==1)new AlertDialog.Builder(this).setMessage("Chiudere la console? Eventuali operazioni in corso sul server non vengono annullate.").setNegativeButton("Annulla",null).setPositiveButton("Continua",(x,y)->{disposeWeb();setup();}).show();
   else if(w==2)new AlertDialog.Builder(this).setMessage("Eliminare cookie e dati locali? Questa operazione non termina necessariamente le sessioni sul server.").setNegativeButton("Annulla",null).setPositiveButton("Cancella",(x,y)->{if(web!=null){web.clearCache(true);web.clearHistory();}disposeWeb();clearSession(()->{if(server!=null)openConsole();else setup();});}).show();
   else if(w==3)saveLogin();
   else if(w==4)fillLogin();
   else if(w==5)new AlertDialog.Builder(this).setMessage("Eliminare le credenziali memorizzate su questo dispositivo?").setNegativeButton("Annulla",null).setPositiveButton("Elimina",(x,y)->{try{vault.clear();toast("Credenziali eliminate.");}catch(Exception e){toast("Impossibile eliminare le credenziali. Cancella i dati dell'app dalle impostazioni Android.");}}).show();
   else new AlertDialog.Builder(this).setTitle("IPTM Mobile 1.0.1").setMessage("Client della console IPTM. Firewall, QoS e configurazioni rimangono sul gateway. Nessuna modifica automatica alle policy. HTTP richiede una rete fidata o una VPN.").setPositiveButton("OK",null).show();
  }).show();
 }
 private void saveLogin(){
  if(server==null||web==null){toast("Collega prima il gateway.");return;}
  final URI gateway=server;
  LinearLayout fields=new LinearLayout(this);fields.setOrientation(LinearLayout.VERTICAL);fields.setPadding(dp(24),dp(8),dp(24),dp(8));
  EditText user=new EditText(this);user.setSingleLine(true);user.setHint("Utente");user.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_NORMAL);fields.addView(user);
  EditText password=new EditText(this);password.setSingleLine(true);password.setHint("Password");password.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);fields.addView(password);
  user.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);password.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
  AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Memorizza credenziali").setMessage("Salvataggio cifrato nel dispositivo, associato a "+gateway.getHost()+":"+ServerAddress.port(gateway)+". Il codice 2FA non viene memorizzato. "+(ServerAddress.cleartext(gateway)?"HTTP non cifra il traffico: usa una rete di amministrazione fidata o WireGuard.":"")).setView(fields).setNegativeButton("Annulla",null).setPositiveButton("Salva",null).create();
  if(dialog.getWindow()!=null)dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
  dialog.setOnShowListener(d->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
   if(user.length()==0||password.length()==0){toast("Inserisci utente e password.");return;}
   if(!gateway.equals(server)){dialog.dismiss();return;}
   try{vault.save(gateway.toString(),user.getText().toString(),password.getText().toString());password.getText().clear();dialog.dismiss();toast("Credenziali memorizzate. Usa Menu > Compila accesso.");}catch(Exception e){toast("Salvataggio non riuscito.");}
  }));
  dialog.setOnDismissListener(d->password.getText().clear());dialog.show();
 }
 private void fillLogin(){
  final WebView view=web;final URI gateway=server;
  if(view==null||gateway==null||!vault.has()){toast("Nessuna credenziale memorizzata. Usa Menu > Memorizza credenziali.");return;}
  if(!ServerAddress.sameOrigin(gateway,view.getUrl())){toast("Apri la pagina di accesso IPTM.");return;}
  try{
   URI current=URI.create(view.getUrl());if(!gateway.getRawPath().equals(current.getRawPath())){toast("Apri la pagina di accesso IPTM.");return;}
   org.json.JSONObject credentials=vault.load(gateway.toString());
   String origin=gateway.getScheme()+"://"+gateway.getRawAuthority();
   String js="(function(){try{const expected=new URL("+org.json.JSONObject.quote(origin)+");if(location.origin!==expected.origin||location.pathname!=="+org.json.JSONObject.quote(gateway.getRawPath())+")return false;"
    +"const forms=Array.from(document.forms).filter(f=>{const a=f.querySelector('input[type=hidden][name=action][value=login]');const u=f.querySelector('input[name=user][autocomplete=username]');const p=f.querySelector('input[type=password][name=pw][autocomplete=current-password]');const csrf=f.querySelector('input[type=hidden][name=csrf]');const target=new URL(f.action,location.href);return a&&u&&p&&csrf&&f.method.toLowerCase()==='post'&&target.origin===expected.origin&&target.pathname===location.pathname;});if(forms.length!==1)return false;"
    +"const f=forms[0];const u=f.querySelector('input[name=user]');const p=f.querySelector('input[name=pw]');if(u.disabled||p.disabled||u.readOnly||p.readOnly||!u.getClientRects().length||!p.getClientRects().length)return false;"
    +"u.value="+org.json.JSONObject.quote(credentials.getString("user"))+";p.value="+org.json.JSONObject.quote(credentials.getString("password"))+";return true;}catch(e){return false;}})()";
   view.evaluateJavascript(js,result->{if(view==web&&gateway.equals(server))toast("true".equals(result)?"Credenziali compilate. Premi Entra e inserisci il codice 2FA, se richiesto.":"Modulo di accesso IPTM non riconosciuto.");});
  }catch(Exception e){toast("Credenziali non utilizzabili. Memorizzale nuovamente.");}
 }
 private void requestDownload(String url,String disposition,String mime){
  if(pendingDownload!=null||!ServerAddress.sameOrigin(server,url)){toast("Download non supportato o esterno.");return;}
  String name=URLUtil.guessFileName(url,disposition,mime).replaceAll("[\\\\/\\p{Cntrl}]","_");
  pendingDownload=url;Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT);i.addCategory(Intent.CATEGORY_OPENABLE);i.setType("application/octet-stream");i.putExtra(Intent.EXTRA_TITLE,name);
  try{startActivityForResult(i,PICK_DOWNLOAD);}catch(RuntimeException e){pendingDownload=null;toast("Impossibile aprire il selettore di destinazione.");}
 }
 @Override protected void onActivityResult(int request,int result,Intent data){
  super.onActivityResult(request,result,data);
  Uri uri=result==RESULT_OK&&data!=null?data.getData():null;
  if(request==PICK_UPLOAD&&upload!=null){upload.onReceiveValue(uri!=null&&"content".equals(uri.getScheme())?new Uri[]{uri}:null);upload=null;}
  if(request==PICK_DOWNLOAD){String url=pendingDownload;pendingDownload=null;if(uri!=null&&url!=null&&"content".equals(uri.getScheme()))download(url,uri);}
 }
 private void download(String url,Uri target){
  final URI allowed=server;
  io.execute(()->{HttpURLConnection conn=null;try{
   URI current=URI.create(url);int redirects=0;
   while(true){
    if(!ServerAddress.sameOrigin(allowed,current.toString()))throw new SecurityException("Origine diversa");
    conn=(HttpURLConnection)current.toURL().openConnection();conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(15000);conn.setReadTimeout(30000);
    String cookie=CookieManager.getInstance().getCookie(current.toString());if(cookie!=null)conn.setRequestProperty("Cookie",cookie);
    int code=conn.getResponseCode();
    if(code==301||code==302||code==303||code==307||code==308){String location=conn.getHeaderField("Location");conn.disconnect();conn=null;if(location==null||++redirects>5)throw new IllegalStateException("Redirect");current=current.resolve(location);continue;}
    if(code!=200||conn.getContentLengthLong()>MAX_DOWNLOAD)throw new IllegalStateException("Download rifiutato");break;
   }
   try(InputStream in=conn.getInputStream();OutputStream out=getContentResolver().openOutputStream(target,"w")){
    if(out==null)throw new IllegalStateException("Destinazione non disponibile");byte[] b=new byte[32768];long total=0;int n;while((n=in.read(b))!=-1){if(Thread.currentThread().isInterrupted())throw new InterruptedException();total+=n;if(total>MAX_DOWNLOAD)throw new IllegalStateException("Limite dimensione");out.write(b,0,n);}
    long expected=conn.getContentLengthLong();if(expected>=0&&expected!=total)throw new IllegalStateException("Download incompleto");
   }
   runOnUiThread(()->toast("Download completato."));
  }catch(Exception e){runOnUiThread(()->toast("Download fallito: il file di destinazione potrebbe essere incompleto. Eliminalo."));}finally{if(conn!=null)conn.disconnect();}});
 }
 @Override public void onBackPressed(){if(web!=null&&web.canGoBack())web.goBack();else super.onBackPressed();}
 @Override protected void onDestroy(){destroyed=true;disposeWeb();io.shutdownNow();super.onDestroy();}
}
EOF
