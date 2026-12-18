$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$form = [Windows.Forms.Form]::new()
$form.Text = 'openHealthHub   /   Local handoff'
$form.ClientSize = [Drawing.Size]::new(568,375)
$form.AutoScaleMode = 'Dpi'
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.TopMost = $true
$form.BackColor = [Drawing.Color]::White
$form.Font = [Drawing.Font]::new('Segoe UI',11)
function New-HandoffLabel($Text,$Y,$Height,$Size,$Bold,$Color) {
    $item = [Windows.Forms.Label]::new()
    $item.Text = $Text
    $item.SetBounds(26,$Y,516,$Height)
    $style = if ($Bold) { [Drawing.FontStyle]::Bold } else { [Drawing.FontStyle]::Regular }
    $item.Font = [Drawing.Font]::new('Segoe UI',$Size,$style)
    $item.ForeColor = [Drawing.ColorTranslator]::FromHtml($Color)
    $form.Controls.Add($item)
}
New-HandoffLabel '015    /    SYNTHETIC ONLY                                     STEP %STEP% OF 3' 23 26 10 $true '#11665d'
New-HandoffLabel '%WHO%' 54 43 19 $true '#162943'
New-HandoffLabel '%PURPOSE%' 105 65 11 $false '#314154'
New-HandoffLabel 'No shift starts here. This check gives no attendance credit or permission to send. Stop if you are not the named person.' 174 55 10 $false '#47586b'
$check = [Windows.Forms.CheckBox]::new()
$check.SetBounds(28,232,510,38)
$check.Text = 'I am %NAME% and I am operating this control myself.'
$form.Controls.Add($check)
New-HandoffLabel 'Local set  %SET%     /     Role key  %KEY%' 279 24 9 $false '#47586b'
$cancel = [Windows.Forms.Button]::new()
$cancel.SetBounds(207,312,113,40)
$cancel.Text = 'Stop'
$cancel.DialogResult = 'Cancel'
$form.Controls.Add($cancel)
$form.CancelButton = $cancel
$button = [Windows.Forms.Button]::new()
$button.SetBounds(329,312,211,40)
$button.Text = 'Confirm my role'
$button.DialogResult = 'OK'
$button.Enabled = $false
$button.BackColor = [Drawing.ColorTranslator]::FromHtml('#11665d')
$button.ForeColor = [Drawing.Color]::White
$button.FlatStyle = 'Flat'
$form.Controls.Add($button)
$check.add_CheckedChanged({ $button.Enabled = $check.Checked })
$form.add_Shown({ $form.Activate() })
$timer = [Windows.Forms.Timer]::new()
$timer.Interval = 120000
$timer.add_Tick({ $form.Close() })
$timer.Start()
try {
    if (($form.ShowDialog() -eq 'OK') -and $check.Checked) {
        [Console]::Out.WriteLine('confirmed')
    }
} finally {
    $timer.Stop()
    $timer.Dispose()
    $form.Dispose()
}
