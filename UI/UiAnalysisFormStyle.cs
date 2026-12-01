using System;
using System.Drawing;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

internal static class UiAnalysisFormStyle
{
    // 기존 컨트롤과 분석 이벤트를 유지하며
    // 화면 표시 속성만 변경
    public static void Apply(Form form)
    {
        ArgumentNullException.ThrowIfNull(form);

        // 고대비 설정과 관계없이 화면 크기 대응 적용
        UiAnalysisFormLayout.Apply(form);

        // Windows 고대비 설정을 우선 존중
        if (SystemInformation.HighContrast)
            return;

        form.SuspendLayout();

        try
        {
            form.BackColor = UiTheme.Background;
            form.ForeColor = UiTheme.TextPrimary;

            foreach (Control control in form.Controls)
            {
                ApplyControl(control);
            }
        }
        finally
        {
            form.ResumeLayout(true);
        }
    }

    // 기존 컨트롤 계층을 유지하며 스타일 적용
    private static void ApplyControl(Control control)
    {
        control.SuspendLayout();

        try
        {
            switch (control)
            {
                case DataGridView grid:
                    StyleGrid(grid);
                    break;

                case Button button:
                    StyleButton(button);
                    break;

                case RichTextBox richText:
                    richText.BackColor = UiTheme.Background;
                    richText.ForeColor = UiTheme.TextPrimary;
                    break;

                case TextBox textBox:
                    textBox.BackColor = textBox.ReadOnly
                        ? UiTheme.Background
                        : UiTheme.SurfaceAlt;

                    textBox.ForeColor = UiTheme.TextPrimary;

                    textBox.BorderStyle =
                        BorderStyle.FixedSingle;
                    break;

                case Label label:
                    StyleLabel(label);
                    break;

                case ComboBox comboBox:
                    comboBox.BackColor = UiTheme.SurfaceAlt;
                    comboBox.ForeColor = UiTheme.TextPrimary;
                    comboBox.FlatStyle = FlatStyle.Flat;
                    break;

                case ListBox listBox:
                    listBox.BackColor = UiTheme.Background;
                    listBox.ForeColor = UiTheme.TextPrimary;
                    break;

                case ListView listView:
                    listView.BackColor = UiTheme.Background;
                    listView.ForeColor = UiTheme.TextPrimary;
                    break;

                case CheckBox checkBox:
                    checkBox.ForeColor = UiTheme.TextPrimary;
                    checkBox.BackColor = Color.Transparent;
                    break;

                case RadioButton radioButton:
                    radioButton.ForeColor = UiTheme.TextPrimary;
                    radioButton.BackColor = Color.Transparent;
                    break;

                case NumericUpDown numeric:
                    numeric.BackColor = UiTheme.SurfaceAlt;
                    numeric.ForeColor = UiTheme.TextPrimary;
                    break;

                case DateTimePicker picker:
                    // Windows 기본 날짜 선택기 기능 유지
                    picker.CalendarForeColor =
                        UiTheme.TextPrimary;

                    picker.CalendarMonthBackground =
                        UiTheme.SurfaceAlt;
                    break;

                case TabPage page:
                    page.UseVisualStyleBackColor = false;
                    page.BackColor = UiTheme.Surface;
                    page.ForeColor = UiTheme.TextPrimary;
                    break;

                case TabControl tabs:
                    tabs.BackColor = UiTheme.Background;
                    tabs.ForeColor = UiTheme.TextPrimary;
                    break;

                case GroupBox group:
                    group.BackColor = UiTheme.Surface;
                    group.ForeColor = UiTheme.TextPrimary;
                    break;

                case TableLayoutPanel table:
                    table.BackColor = UiTheme.Background;
                    table.ForeColor = UiTheme.TextPrimary;
                    break;

                case FlowLayoutPanel flow:
                    flow.BackColor = UiTheme.Background;
                    flow.ForeColor = UiTheme.TextPrimary;
                    break;

                case Panel panel:
                    panel.BackColor = UiTheme.Surface;
                    panel.ForeColor = UiTheme.TextPrimary;
                    break;
            }

            // 입력 컨트롤 내부의 Windows 기본 구성은 유지
            if (control is DataGridView ||
                control is NumericUpDown ||
                control is DateTimePicker ||
                control is ComboBox ||
                control is ListView ||
                control is TextBoxBase)
            {
                return;
            }

            foreach (Control child in control.Controls)
            {
                ApplyControl(child);
            }
        }
        finally
        {
            control.ResumeLayout(false);
        }
    }

    // 기존 버튼의 기능 및 활성화 상태 유지
    private static void StyleButton(Button button)
    {
        bool primary =
            button.BackColor.ToArgb() ==
                UiTheme.Primary.ToArgb();

        button.FlatStyle = FlatStyle.Flat;
        button.UseVisualStyleBackColor = false;

        button.BackColor = primary
            ? UiTheme.Primary
            : UiTheme.SurfaceAlt;

        button.ForeColor = UiTheme.TextPrimary;

        button.FlatAppearance.BorderSize = 1;
        button.FlatAppearance.BorderColor = UiTheme.Border;

        button.FlatAppearance.MouseOverBackColor =
            primary
                ? UiTheme.PrimaryHover
                : UiTheme.Border;

        button.Cursor = Cursors.Hand;

        // 기존 활성화 상태에 따른 표시 연결
        UiButtonStateStyle.Bind(button);
    }

    // 기존 위험 상태 색상의 의미를 유지
    private static void StyleLabel(Label label)
    {
        label.BackColor = Color.Transparent;

        Color color = label.ForeColor;

        // 기존 어두운 일반 텍스트만 밝은 색상으로 변환
        // 빨강, 노랑, 초록 등 의미 있는 상태 색상은 유지
        bool neutral =
            Math.Abs(color.R - color.G) < 45 &&
            Math.Abs(color.G - color.B) < 65;

        if (neutral && color.GetBrightness() < 0.45f)
        {
            label.ForeColor = UiTheme.TextPrimary;
        }
    }

    // 기존 테이블의 데이터 및 열 구성 유지
    private static void StyleGrid(DataGridView grid)
    {
        grid.BackgroundColor = UiTheme.Background;
        grid.GridColor = UiTheme.Border;
        grid.EnableHeadersVisualStyles = false;

        grid.ColumnHeadersDefaultCellStyle.BackColor =
            UiTheme.SurfaceAlt;

        grid.ColumnHeadersDefaultCellStyle.ForeColor =
            UiTheme.TextPrimary;

        grid.ColumnHeadersDefaultCellStyle.SelectionBackColor =
            UiTheme.SurfaceAlt;

        grid.ColumnHeadersDefaultCellStyle.SelectionForeColor =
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

        grid.AlternatingRowsDefaultCellStyle.ForeColor =
            UiTheme.TextPrimary;

        grid.AlternatingRowsDefaultCellStyle.SelectionBackColor =
            UiTheme.Primary;

        grid.AlternatingRowsDefaultCellStyle.SelectionForeColor =
            UiTheme.TextPrimary;

        grid.RowHeadersDefaultCellStyle.BackColor =
            UiTheme.SurfaceAlt;

        grid.RowHeadersDefaultCellStyle.ForeColor =
            UiTheme.TextPrimary;
    }
}
