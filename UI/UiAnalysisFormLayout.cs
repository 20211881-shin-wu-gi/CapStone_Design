using System;
using System.Drawing;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

internal static class UiAnalysisFormLayout
{
    // 기존 분석 컨트롤 및 이벤트를 유지하면서
    // 모니터 작업 영역에 맞는 화면 크기 적용
    public static void Apply(Form form)
    {
        ArgumentNullException.ThrowIfNull(form);

        // 초기 DPI 크기 조정이 끝난 후 적용
        form.Shown += (_, _) =>
        {
            if (form.IsDisposed)
                return;

            ConfigureViewport(form);
        };
    }

    private static void ConfigureViewport(Form form)
    {
        // 기존 화면의 최소 크기를 콘텐츠 기준으로 보관
        Size originalMinimum = form.MinimumSize;

        int frameWidth = Math.Max(
            0, form.Width - form.ClientSize.Width);

        int frameHeight = Math.Max(
            0, form.Height - form.ClientSize.Height);

        int contentWidth = originalMinimum.Width > 0
            ? Math.Max(1, originalMinimum.Width - frameWidth)
            : form.ClientSize.Width;

        int contentHeight = originalMinimum.Height > 0
            ? Math.Max(1, originalMinimum.Height - frameHeight)
            : form.ClientSize.Height;

        form.SuspendLayout();

        try
        {
            // 기존 레이아웃을 유지하고 스크롤 범위 설정
            form.AutoScroll = true;

            form.AutoScrollMinSize = new Size(
                contentWidth,
                contentHeight);

            FitToWorkingArea(form, originalMinimum);
        }
        finally
        {
            form.ResumeLayout(true);
        }

        // 모니터 이동 또는 DPI 변경 시 화면 영역 재확인
        form.DpiChanged += (_, _) =>
        {
            if (form.IsDisposed || !form.IsHandleCreated)
                return;

            form.BeginInvoke(new Action(() =>
            {
                if (form.IsDisposed)
                    return;

                FitToWorkingArea(form, originalMinimum);
            }));
        };
    }

    // 작업 표시줄을 제외한 모니터 작업 영역 사용
    private static void FitToWorkingArea(
        Form form,
        Size originalMinimum)
    {
        Rectangle area =
            Screen.FromControl(form).WorkingArea;

        int margin = Scale(form, 16);

        int availableWidth = Math.Max(
            1, area.Width - margin * 2);

        int availableHeight = Math.Max(
            1, area.Height - margin * 2);

        // 작은 화면에서도 창 크기 축소가 가능하도록 처리
        int minimumWidth = Math.Min(
            originalMinimum.Width > 0
                ? originalMinimum.Width
                : Scale(form, 760),
            availableWidth);

        int minimumHeight = Math.Min(
            originalMinimum.Height > 0
                ? originalMinimum.Height
                : Scale(form, 540),
            availableHeight);

        form.MinimumSize = new Size(
            minimumWidth,
            minimumHeight);

        // 최대화 및 최소화 상태를 강제로 변경하지 않음
        if (form.WindowState != FormWindowState.Normal)
            return;

        int width = Math.Min(
            form.Width, availableWidth);

        int height = Math.Min(
            form.Height, availableHeight);

        width = Math.Max(width, minimumWidth);
        height = Math.Max(height, minimumHeight);

        // 창이 모니터 작업 영역 밖으로 벗어나지 않도록 보정
        int left = Math.Clamp(
            form.Left,
            area.Left,
            Math.Max(area.Left, area.Right - width));

        int top = Math.Clamp(
            form.Top,
            area.Top,
            Math.Max(area.Top, area.Bottom - height));

        form.SetBounds(left, top, width, height);
    }

    // 현재 Windows DPI 기준 크기 계산
    private static int Scale(Form form, int value)
    {
        return Math.Max(
            1,
            (int)Math.Round(
                value * form.DeviceDpi / 96.0));
    }
}
