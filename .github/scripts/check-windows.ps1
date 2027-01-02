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
  [DllImport("user32")] static extern bool GetWindowRect(IntPtr h, out Rect r);
  [DllImport("user32", CharSet=CharSet.Unicode)] static extern IntPtr FindWindowEx(IntPtr h, IntPtr after, string cls, string title);
  [DllImport("user32")] static extern IntPtr GetDC(IntPtr h);
  [DllImport("user32")] static extern int ReleaseDC(IntPtr h, IntPtr dc);
  [DllImport("gdi32")] static extern uint GetPixel(IntPtr dc,int x,int y);
  [DllImport("user32")] public static extern bool MoveWindow(IntPtr h,int x,int y,int w,int height,bool repaint);
  public static string Detail="no responsive main window";
  public static bool Painted(IntPtr h, int width, int height) {
    Rect frame,parent,child;
    Detail="cannot read main window bounds";
    if(!GetWindowRect(h,out frame) || !GetClientRect(h,out parent)) return false;
    int w=frame.right-frame.left, hgt=frame.bottom-frame.top;
    Detail="frame "+w+"x"+hgt+" client "+parent.right+"x"+parent.bottom;
    if(width!=0 && (w!=width || hgt!=height)) return false;
    IntPtr view=FindWindowEx(h,IntPtr.Zero,"FLUTTERVIEW",null);
    if(view==IntPtr.Zero) { Detail+=" missing FLUTTERVIEW"; return false; }
    if(!GetClientRect(view,out child)) { Detail+=" cannot read child bounds"; return false; }
    Detail+=" child "+child.right+"x"+child.bottom;
    if(parent.right!=child.right || parent.bottom!=child.bottom || child.right<400 || child.bottom<300) return false;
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
  foreach ($size in (0,0),(700,600),(980,600),(700,500)) {
    $width,$height=$size
    if ($width -and ![Preview]::MoveWindow($app.MainWindowHandle,0,0,$width,$height,$true)) { throw 'Resize failed' }
    $deadline=[DateTime]::UtcNow.AddSeconds(20)
    $consecutive=0
    do {
      Start-Sleep -Milliseconds 200
      $app.Refresh()
      if ($app.HasExited) { throw 'Preview exited during startup' }
      [Preview]::Detail='no responsive main window'
      $ok=$app.MainWindowHandle -ne 0 -and $app.Responding -and [Preview]::Painted($app.MainWindowHandle,$width,$height)
      if ($ok) { $consecutive++ } else { $consecutive=0 }
    } until ($consecutive -ge 2 -or [DateTime]::UtcNow -ge $deadline)
    if ($consecutive -lt 2) { throw "No stable rendered client at ${width}x${height}: $([Preview]::Detail)" }
    Write-Host "Rendered $([Preview]::Detail)"
  }
} finally {
  if (!$app.HasExited) { $app.Kill(); $app.WaitForExit() }
}
