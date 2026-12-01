using System.Drawing;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

internal static class UiControlFactory
{
    // 공통 버튼 생성
    public static Button CreateButton(
        string text,
        bool primary = false)
    {
        var button = new Button
        {
            Text = text,
            AutoSize = true,
            MinimumSize = new Size(
                120, UiTheme.ButtonHeight),

            Padding = new Padding(12, 4, 12, 4),

            Margin = new Padding(4),

            BackColor = primary
                ? UiTheme.Primary
                : UiTheme.SurfaceAlt,

            ForeColor = UiTheme.TextPrimary,
            FlatStyle = FlatStyle.Flat,
            UseVisualStyleBackColor = false,
            Cursor = Cursors.Hand,
            Font = UiTheme.CreateBodyFont()
        };

        button.FlatAppearance.BorderSize = 0;

        button.FlatAppearance.MouseOverBackColor =
            primary
                ? UiTheme.PrimaryHover
                : UiTheme.Border;

        // 활성화 상태에 따른 공통 표시 연결
        UiButtonStateStyle.Bind(button);

        return button;
    }

    // 화면 제목 생성
    public static Label CreateTitle(string text)
    {
        return new Label
        {
            Text = text,
            AutoSize = true,
            Font = UiTheme.CreateTitleFont(),
            ForeColor = UiTheme.TextPrimary,
            Margin = new Padding(0, 0, 0, 8)
        };
    }

    // 일반 설명 라벨 생성
    public static Label CreateLabel(
        string text,
        bool muted = false)
    {
        return new Label
        {
            Text = text,
            AutoSize = true,

            ForeColor = muted
                ? UiTheme.TextMuted
                : UiTheme.TextPrimary,

            Font = UiTheme.CreateBodyFont(),
            Margin = new Padding(4)
        };
    }

    // 정보 표시용 패널 생성
    public static Panel CreateSurface()
    {
        return new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = UiTheme.Surface,
            Padding = new Padding(
                UiTheme.NormalSpacing),

            Margin = new Padding(
                UiTheme.SmallSpacing)
        };
    }

    // 읽기 전용 상세 증거 출력 영역 생성
    public static TextBox CreateEvidenceBox()
    {
        return new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            WordWrap = false,
            ScrollBars = ScrollBars.Both,

            BackColor = UiTheme.Background,
            ForeColor = UiTheme.TextPrimary,

            BorderStyle = BorderStyle.FixedSingle,
            Font = UiTheme.CreateEvidenceFont()
        };
    }

    // 읽기 전용 분석 결과 테이블 생성
    public static DataGridView CreateReadOnlyGrid()
    {
        var grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,

            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,

            RowHeadersVisible = false,
            MultiSelect = false,

            SelectionMode =
                DataGridViewSelectionMode.FullRowSelect,

            AutoSizeColumnsMode =
                DataGridViewAutoSizeColumnsMode.Fill,

            BackgroundColor = UiTheme.Background,
            GridColor = UiTheme.Border,

            BorderStyle = BorderStyle.None,
            EnableHeadersVisualStyles = false,

            Font = UiTheme.CreateBodyFont()
        };

        grid.ColumnHeadersDefaultCellStyle.BackColor =
            UiTheme.SurfaceAlt;

        grid.ColumnHeadersDefaultCellStyle.ForeColor =
            UiTheme.TextPrimary;

        grid.DefaultCellStyle.BackColor =
            UiTheme.Surface;

        grid.DefaultCellStyle.ForeColor =
            UiTheme.TextPrimary;

        grid.DefaultCellStyle.SelectionBackColor =
            UiTheme.Primary;

        grid.DefaultCellStyle.SelectionForeColor =
            UiTheme.TextPrimary;

        grid.AlternatingRowsDefaultCellStyle.BackColor =
            UiTheme.SurfaceAlt;

        return grid;
    }
}
