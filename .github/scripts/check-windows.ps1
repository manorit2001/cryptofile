# Run only the extracted CI binary, never attach to an existing desktop process.
param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'CI desktop required' }
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class Preview {
  [StructLayout(LayoutKind.Sequential)] public struct Rect { public int left,top,right,bottom; }
  [DllImport("user32")] static extern bool GetClientRect(IntPtr h, out Rect r);
  [DllImport("user32")] static extern IntPtr GetWindow(IntPtr h, uint op);
  [DllImport("user32")] static extern IntPtr GetDC(IntPtr h);
  [DllImport("user32")] static extern int ReleaseDC(IntPtr h, IntPtr dc);
  [DllImport("gdi32")] static extern uint GetPixel(IntPtr dc,int x,int y);
  [DllImport("user32")] public static extern bool MoveWindow(IntPtr h,int x,int y,int w,int height,bool repaint);
  public static string Detail="no responsive main window";
  public static bool Painted(IntPtr h) {
    Detail="missing child or mismatched geometry";
    Rect parent,child;
    IntPtr view=GetWindow(h,5);
    if(view==IntPtr.Zero || !GetClientRect(h,out parent) || !GetClientRect(view,out child) ||
       parent.right!=child.right || parent.bottom!=child.bottom || child.right<400 || child.bottom<300) return false;
    Detail="client "+child.right+"x"+child.bottom;
    IntPtr dc=GetDC(view);
    if(dc==IntPtr.Zero) return false;
    try {
      uint first=GetPixel(dc,10,10);
      Detail+=" first="+first;
      if(first==0 || first==0xffffffff) return false;
      bool content=false;
      for(int y=12;y<child.bottom-10;y+=9) {
        uint edge=GetPixel(dc,child.right-10,y);
        if(edge==0 || edge==0xffffffff) { Detail+=" right edge y="+y+" value="+edge; return false; }
        for(int x=10;!content && x<child.right-10;x+=11) {
          uint pixel=GetPixel(dc,x,y);
          if(pixel!=first && pixel!=0xffffffff) content=true;
        }
      }
      for(int x=10;x<child.right-10;x+=11) {
        uint edge=GetPixel(dc,x,child.bottom-10);
        if(edge==0 || edge==0xffffffff) { Detail+=" bottom edge x="+x+" value="+edge; return false; }
      }
      if (!content) Detail+=" uniform surface";
      return content;
    } finally {ReleaseDC(view,dc);}
  }
}
'@
$app=Start-Process -FilePath (Join-Path $Directory 'cryptofile.exe') -WorkingDirectory $env:RUNNER_TEMP -PassThru
try {
  foreach ($width in 0,700,980) {
    if ($width -and ![Preview]::MoveWindow($app.MainWindowHandle,0,0,$width,600,$true)) { throw 'Resize failed' }
    $deadline=[DateTime]::UtcNow.AddSeconds(20)
    do {
      Start-Sleep -Milliseconds 200
      $app.Refresh()
      if ($app.HasExited) { throw 'Preview exited during startup' }
      $ok=$app.MainWindowHandle -ne 0 -and $app.Responding -and [Preview]::Painted($app.MainWindowHandle)
    } until ($ok -or [DateTime]::UtcNow -ge $deadline)
    if (!$ok) { throw "No usable rendered client area at width ${width}: $([Preview]::Detail)" }
  }
} finally {
  if (!$app.HasExited) { $app.Kill(); $app.WaitForExit() }
}
