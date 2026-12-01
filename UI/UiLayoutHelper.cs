using System.Drawing;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

internal static class UiLayoutHelper
{
    // 공통 Form 초기 설정
    public static void ConfigureForm(Form form)
    {
        ArgumentNullException.ThrowIfNull(form);

        form.BackColor = UiTheme.Background;
        form.ForeColor = UiTheme.TextPrimary;

        form.AutoScaleMode = AutoScaleMode.Dpi;

        form.AutoScaleDimensions =
            new SizeF(96F, 96F);

        form.Font = UiTheme.CreateBodyFont();
    }

    // 화면 크기에 대응하는 기본 레이아웃 생성
    public static TableLayoutPanel CreateRootLayout()
    {
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 0,

            GrowStyle =
                TableLayoutPanelGrowStyle.AddRows,

            BackColor = UiTheme.Background,

            Padding = new Padding(
                UiTheme.NormalSpacing)
        };

        layout.ColumnStyles.Add(
            new ColumnStyle(
                SizeType.Percent, 100));

        return layout;
    }

    // 지정된 크기 정책으로 행 추가
    public static void AddRow(
        TableLayoutPanel layout,
        Control control,
        SizeType sizeType,
        float height = 0)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentNullException.ThrowIfNull(control);

        if (sizeType != SizeType.AutoSize &&
            height <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(height));
        }

        int row = layout.RowCount;

        layout.RowCount++;

        layout.RowStyles.Add(
            new RowStyle(sizeType, height));

        control.Dock = DockStyle.Fill;

        layout.Controls.Add(control, 0, row);
    }

    // 버튼 자동 줄바꿈을 지원하는 도구 모음 생성
    public static FlowLayoutPanel CreateToolbar()
    {
        return new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode =
                AutoSizeMode.GrowAndShrink,

            WrapContents = true,

            FlowDirection =
                FlowDirection.LeftToRight,

            BackColor = UiTheme.Background,

            Padding = new Padding(0),
            Margin = new Padding(0)
        };
    }
}
