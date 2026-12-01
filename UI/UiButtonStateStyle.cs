using System;
using System.Drawing;
using System.Runtime.CompilerServices;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

internal static class UiButtonStateStyle
{
    // 비활성화 상태 전용 색상
    private static readonly Color DisabledBackground =
        Color.FromArgb(51, 65, 85);

    private static readonly Color DisabledForeground =
        Color.FromArgb(203, 213, 225);

    private static readonly Color DisabledBorder =
        Color.FromArgb(71, 85, 105);

    // 버튼별 기존 스타일 보관
    private sealed class ButtonStyleState
    {
        public Color Background { get; init; }

        public Color Foreground { get; init; }

        public Color Border { get; init; }

        public Color Hover { get; init; }

        public Color MouseDown { get; init; }

        public Cursor Cursor { get; init; } =
            Cursors.Default;
    }

    // 중복 이벤트 등록 방지 및 객체 수명 관리
    private static readonly
        ConditionalWeakTable<Button, ButtonStyleState>
        States = new();

    // 기존 버튼 객체와 이벤트를 유지하며 상태 표시 연결
    public static void Bind(Button button)
    {
        ArgumentNullException.ThrowIfNull(button);

        if (SystemInformation.HighContrast)
            return;

        if (States.TryGetValue(button, out _))
            return;

        var state = new ButtonStyleState
        {
            Background = button.BackColor,
            Foreground = button.ForeColor,
            Border = button.FlatAppearance.BorderColor,
            Hover = button.FlatAppearance.MouseOverBackColor,
            MouseDown =
                button.FlatAppearance.MouseDownBackColor,
            Cursor = button.Cursor
        };

        States.Add(button, state);

        button.EnabledChanged += OnEnabledChanged;
        button.Paint += OnPaint;

        ApplyState(button, state);
    }

    // 기존 활성화 상태 변경 이벤트에 표시 처리만 추가
    private static void OnEnabledChanged(
        object? sender,
        EventArgs e)
    {
        if (sender is Button button &&
            States.TryGetValue(button, out var state))
        {
            ApplyState(button, state);
        }
    }

    // 활성화 상태에 따라 기존 색상 복원 또는 회색 적용
    private static void ApplyState(
        Button button,
        ButtonStyleState state)
    {
        if (button.IsDisposed)
            return;

        bool useOriginal =
            button.Enabled ||
            SystemInformation.HighContrast;

        button.BackColor = useOriginal
            ? state.Background
            : DisabledBackground;

        button.ForeColor = useOriginal
            ? state.Foreground
            : DisabledForeground;

        button.FlatAppearance.BorderColor = useOriginal
            ? state.Border
            : DisabledBorder;

        button.FlatAppearance.MouseOverBackColor =
            useOriginal
                ? state.Hover
                : DisabledBackground;

        button.FlatAppearance.MouseDownBackColor =
            useOriginal
                ? state.MouseDown
                : DisabledBackground;

        button.Cursor = button.Enabled
            ? state.Cursor
            : Cursors.Default;

        button.Invalidate();
    }

    // WinForms 기본 비활성화 텍스트의 낮은 대비 보완
    private static void OnPaint(
        object? sender,
        PaintEventArgs e)
    {
        if (sender is not Button button ||
            button.Enabled ||
            button.IsDisposed ||
            SystemInformation.HighContrast ||
            button.FlatStyle != FlatStyle.Flat)
        {
            return;
        }

        // 이미지가 포함된 버튼은 기존 렌더링 유지
        if (button.Image != null ||
            button.ImageList != null ||
            button.BackgroundImage != null)
        {
            return;
        }

        Rectangle area = button.ClientRectangle;

        int inset = Math.Max(
            2,
            button.FlatAppearance.BorderSize + 1);

        area.Inflate(-inset, -inset);

        if (area.Width <= 0 || area.Height <= 0)
            return;

        // 기본 비활성화 글자가 그려진 내부 영역 정리
        using (var brush =
            new SolidBrush(DisabledBackground))
        {
            e.Graphics.FillRectangle(brush, area);
        }

        // 기존 버튼 여백 유지
        Rectangle textArea = Rectangle.FromLTRB(
            area.Left + button.Padding.Left,
            area.Top + button.Padding.Top,
            area.Right - button.Padding.Right,
            area.Bottom - button.Padding.Bottom);

        if (textArea.Width <= 0 ||
            textArea.Height <= 0)
        {
            return;
        }

        TextFormatFlags flags =
            TextFormatFlags.WordBreak |
            TextFormatFlags.PreserveGraphicsClipping;

        // 기존 버튼 텍스트 정렬 유지
        flags |= button.TextAlign switch
        {
            ContentAlignment.TopLeft or
            ContentAlignment.MiddleLeft or
            ContentAlignment.BottomLeft
                => TextFormatFlags.Left,

            ContentAlignment.TopRight or
            ContentAlignment.MiddleRight or
            ContentAlignment.BottomRight
                => TextFormatFlags.Right,

            _ => TextFormatFlags.HorizontalCenter
        };

        flags |= button.TextAlign switch
        {
            ContentAlignment.TopLeft or
            ContentAlignment.TopCenter or
            ContentAlignment.TopRight
                => TextFormatFlags.Top,

            ContentAlignment.BottomLeft or
            ContentAlignment.BottomCenter or
            ContentAlignment.BottomRight
                => TextFormatFlags.Bottom,

            _ => TextFormatFlags.VerticalCenter
        };

        if (!button.UseMnemonic)
            flags |= TextFormatFlags.NoPrefix;
        else
            flags |= TextFormatFlags.HidePrefix;

        if (button.RightToLeft == RightToLeft.Yes)
            flags |= TextFormatFlags.RightToLeft;

        TextRenderer.DrawText(
            e.Graphics,
            button.Text,
            button.Font,
            textArea,
            DisabledForeground,
            flags);
    }
}
