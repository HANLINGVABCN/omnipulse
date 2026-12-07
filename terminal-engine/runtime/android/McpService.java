package app.shellpilot.client;
import android.app.*;
import android.content.Intent;
import android.os.*;

/** Keep the main application process available to MCP clients and remote Web service. */
public final class McpService extends Service {
 public static volatile boolean active=false;
 public IBinder onBind(Intent intent){return null;}
 public int onStartCommand(Intent intent,int flags,int id){
  boolean webEnabled=intent!=null&&intent.getBooleanExtra("webEnabled",false);
  boolean mcpEnabled=intent==null||intent.getBooleanExtra("mcpEnabled",true);
  String title;
  String text;
  if(webEnabled&&mcpEnabled){
   title="ShellPilot 远程 Web 与 MCP";
   text="远程网页与 MCP 接口运行中，点击返回设置";
  }else if(webEnabled){
   title="ShellPilot 远程 Web 服务";
   text="远程网页控制台已开启，点击返回设置";
  }else{
   title="ShellPilot MCP";
   text="HTTP / SSE 接口已开启，点击返回设置";
  }
  NotificationManager manager=(NotificationManager)getSystemService(NOTIFICATION_SERVICE);
  if(Build.VERSION.SDK_INT>=26)manager.createNotificationChannel(new NotificationChannel("mcp","ShellPilot 后台服务",NotificationManager.IMPORTANCE_LOW));
  Notification.Builder notification=Build.VERSION.SDK_INT>=26?new Notification.Builder(this,"mcp"):new Notification.Builder(this);
  notification.setSmallIcon(android.R.drawable.ic_menu_manage).setContentTitle(title).setContentText(text).setOngoing(true);
  Intent open=getPackageManager().getLaunchIntentForPackage(getPackageName());
  if(open!=null)notification.setContentIntent(PendingIntent.getActivity(this,0,open,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE));
  startForeground(2,notification.build());active=true;return START_NOT_STICKY;
 }
 public void onDestroy(){active=false;stopForeground(true);super.onDestroy();}
}
