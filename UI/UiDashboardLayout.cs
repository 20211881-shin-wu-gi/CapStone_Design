using System;
using System.Drawing;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

internal static class UiDashboardLayout
{
    // 기존 분석 컨트롤을 재사용하여 화면만 재구성
    public static void Apply(
        Form form,
        Label title,
        Label subtitle,
        Button[] buttons,
        Label fileName,
        Label product,
        Label risk,
        Label writable,
        Label verification,
        Label[] actionValues,
        Label reason,
        TextBox evidence)
    {
        ArgumentNullException.ThrowIfNull(form);

        if (buttons.Length != 8 ||
            actionValues.Length != 6)
        {
            throw new ArgumentException(
                "메인 화면 컨트롤 구성 불일치");
        }

        form.SuspendLayout();

        try
        {
            // 기존 패널은 재사용할 컨트롤을 옮긴 뒤 정리
            var oldControls = new Control[form.Controls.Count];
            form.Controls.CopyTo(oldControls, 0);

            UiLayoutHelper.ConfigureForm(form);

            form.AutoScroll = false;
            form.MinimumSize = new Size(760, 540);
            form.ClientSize = new Size(1180, 850);
            form.StartPosition =
                FormStartPosition.CenterScreen;

            // 작은 화면에서는 전체 화면 스크롤 제공
            var viewport = new Panel
            {
                Dock = DockStyle.Fill,
                AutoScroll = true,
                BackColor = UiTheme.Background
            };

            var root = UiLayoutHelper.CreateRootLayout();

            root.Dock = DockStyle.None;
            root.Location = Point.Empty;
            root.Margin = Padding.Empty;

            // 제목 영역
            var heading = CreateStack();

            title.Font = UiTheme.CreateTitleFont();
            title.ForeColor = UiTheme.TextPrimary;
            title.AutoSize = true;
            title.Margin = new Padding(0, 0, 0, 4);

            subtitle.ForeColor = UiTheme.TextMuted;
            subtitle.AutoSize = true;
            subtitle.Margin = new Padding(0, 0, 0, 8);

            AddAutoRow(heading, title);
            AddAutoRow(heading, subtitle);

            UiLayoutHelper.AddRow(
                root, heading, SizeType.AutoSize);

            // 기존 버튼 및 이벤트를 그대로 재사용
            var toolbar = UiLayoutHelper.CreateToolbar();

            for (int i = 0; i < buttons.Length; i++)
            {
                var button = buttons[i];

                button.Dock = DockStyle.None;
                button.Anchor = AnchorStyles.None;
                button.AutoSize = true;
                button.AutoSizeMode =
                    AutoSizeMode.GrowAndShrink;

                button.MinimumSize = new Size(
                    135, UiTheme.ButtonHeight);

                button.Padding = new Padding(10, 4, 10, 4);
                button.Margin = new Padding(3);
                button.Font = UiTheme.CreateBodyFont();
                button.FlatStyle = FlatStyle.Flat;
                button.UseVisualStyleBackColor = false;
                button.FlatAppearance.BorderSize = 0;
                button.Cursor = Cursors.Hand;

                bool primary = i == 0 || i == 6 || i == 7;

                button.BackColor = primary
                    ? UiTheme.Primary
                    : UiTheme.SurfaceAlt;

                button.ForeColor = UiTheme.TextPrimary;

                button.FlatAppearance.MouseOverBackColor =
                    primary
                        ? UiTheme.PrimaryHover
                        : UiTheme.Border;

                // 기존 버튼 상태에 따른 표시 연결
                UiButtonStateStyle.Bind(button);

                toolbar.Controls.Add(button);
            }

            UiLayoutHelper.AddRow(
                root, toolbar, SizeType.AutoSize);

            // MSI 파일 및 제품 정보
            var package = CreateStack(true);

            AddAutoRow(package,
                UiControlFactory.CreateLabel(
                    "PACKAGE INFORMATION / 분석 대상", true));

            PrepareValue(fileName, 14, true);
            PrepareValue(product, 10, false);

            product.ForeColor = UiTheme.TextMuted;

            AddAutoRow(package, fileName);
            AddAutoRow(package, product);

            UiLayoutHelper.AddRow(
                root, package, SizeType.AutoSize);

            // 위험 판정과 접근 권한 및 실행 증거 분리
            var statusGrid = CreateGrid(3, 1);

            AddStatusCard(statusGrid, 0,
                "위험 판정", risk);

            AddStatusCard(statusGrid, 1,
                "사용자 쓰기 권한", writable);

            AddStatusCard(statusGrid, 2,
                "실행 증거", verification);

            // 표시 색상만 변경하며 실제 판정 문자열은 유지
            risk.TextChanged += (_, _) =>
                risk.ForeColor =
                    UiStatusPresenter.GetLegacyRiskColor(
                        risk.Text);

            writable.TextChanged += (_, _) =>
                writable.ForeColor =
                    UiStatusPresenter.GetWritableColor(
                        writable.Text);

            verification.TextChanged += (_, _) =>
                verification.ForeColor =
                    UiStatusPresenter.GetVerificationColor(
                        verification.Text);

            UiLayoutHelper.AddRow(
                root, statusGrid, SizeType.AutoSize);

            // 과거 실행 증거의 해석 범위 안내
            var boundary = UiControlFactory.CreateLabel(
                "과거 SYSTEM 실행 확인은 비인가 권한상승 성공을 의미하지 않습니다.",
                true);

            AddWrappedRow(root, boundary);

            // CustomAction 정보 영역
            var actionSection = CreateStack(true);

            AddAutoRow(actionSection,
                CreateSectionTitle("CustomAction 분석"));

            var actionGrid = CreateGrid(3, 2);

            string[] names =
            {
                "Action Name",
                "Action Type",
                "Base Type",
                "Execution Type",
                "Execution Mode",
                "Impersonation"
            };

            for (int i = 0; i < names.Length; i++)
            {
                var item = CreateStack();

                item.Padding = new Padding(6);

                AddAutoRow(item,
                    UiControlFactory.CreateLabel(
                        names[i], true));

                PrepareValue(actionValues[i], 11, true);

                AddAutoRow(item, actionValues[i]);

                actionGrid.Controls.Add(
                    item, i % 3, i / 3);
            }

            AddAutoRow(actionSection, actionGrid);

            UiLayoutHelper.AddRow(
                root, actionSection, SizeType.AutoSize);

            // 위험 분석 근거 영역
            var reasonSection = CreateStack(true);

            AddAutoRow(reasonSection,
                CreateSectionTitle("위험 분석 근거"));

            PrepareValue(reason, 10, false);

            reason.ForeColor = UiTheme.TextMuted;

            AddAutoRow(reasonSection, reason);

            UiLayoutHelper.AddRow(
                root, reasonSection, SizeType.AutoSize);

            // 기존 상세 분석 결과를 그대로 표시
            var logSection = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 2,
                Padding = new Padding(12),
                Margin = new Padding(0, 4, 0, 0),
                BackColor = UiTheme.Surface,
                MinimumSize = new Size(0, 220)
            };

            logSection.ColumnStyles.Add(
                new ColumnStyle(SizeType.Percent, 100));

            logSection.RowStyles.Add(
                new RowStyle(SizeType.AutoSize));

            logSection.RowStyles.Add(
                new RowStyle(SizeType.Percent, 100));

            logSection.Controls.Add(
                CreateSectionTitle("상세 분석 결과"),
                0, 0);

            evidence.Dock = DockStyle.Fill;
            evidence.Multiline = true;
            evidence.ReadOnly = true;
            evidence.WordWrap = false;
            evidence.ScrollBars = ScrollBars.Both;
            evidence.BackColor = UiTheme.Background;
            evidence.ForeColor = UiTheme.TextPrimary;
            evidence.Font = UiTheme.CreateEvidenceFont();
            evidence.BorderStyle =
                BorderStyle.FixedSingle;

            logSection.Controls.Add(evidence, 0, 1);

            UiLayoutHelper.AddRow(
                root, logSection, SizeType.Percent, 100);

            // 이전 패널에서 필요한 컨트롤이 모두 이동된 뒤 제거
            foreach (var control in oldControls)
            {
                form.Controls.Remove(control);
                control.Dispose();
            }

            viewport.Controls.Add(root);
            form.Controls.Add(viewport);

            bool resizing = false;

            void ResizeDashboard()
            {
                if (resizing || form.IsDisposed)
                    return;

                resizing = true;

                try
                {
                    float scale =
                        Math.Max(1f, form.DeviceDpi / 96f);

                    int minWidth = (int)(720 * scale);
                    int minHeight = (int)(940 * scale);

                    int width = Math.Max(
                        minWidth,
                        viewport.ClientSize.Width -
                        SystemInformation.VerticalScrollBarWidth);

                    root.Width = width;

                    root.Height = Math.Max(
                        minHeight,
                        viewport.ClientSize.Height);

                    // 자동 줄바꿈 영역의 실제 높이 반영
                    root.PerformLayout();

                    int preferredHeight =
                        root.GetPreferredSize(
                            new Size(width, 0)).Height;

                    root.Height = Math.Max(
                        root.Height,
                        preferredHeight);

                    viewport.AutoScrollMinSize =
                        root.Size;
                }
                finally
                {
                    resizing = false;
                }
            }

            viewport.SizeChanged += (_, _) =>
                ResizeDashboard();

            form.Shown += (_, _) =>
                ResizeDashboard();

            reason.TextChanged += (_, _) =>
                ResizeDashboard();

            fileName.TextChanged += (_, _) =>
                ResizeDashboard();

            product.TextChanged += (_, _) =>
                ResizeDashboard();

            foreach (var value in actionValues)
            {
                value.TextChanged += (_, _) =>
                    ResizeDashboard();
            }

            ResizeDashboard();
        }
        finally
        {
            form.ResumeLayout(true);
        }
    }

    // 세로 자동 크기 레이아웃
    private static TableLayoutPanel CreateStack(
        bool surface = false)
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 0,
            GrowStyle = TableLayoutPanelGrowStyle.AddRows,

            BackColor = surface
                ? UiTheme.Surface
                : UiTheme.Background,

            Padding = surface
                ? new Padding(12)
                : Padding.Empty,

            Margin = new Padding(0, 4, 0, 4)
        };

        panel.ColumnStyles.Add(
            new ColumnStyle(SizeType.Percent, 100));

        return panel;
    }

    // 균등 너비의 정보 카드 레이아웃
    private static TableLayoutPanel CreateGrid(
        int columns,
        int rows)
    {
        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = columns,
            RowCount = rows,
            GrowStyle = TableLayoutPanelGrowStyle.FixedSize,
            Margin = Padding.Empty
        };

        for (int i = 0; i < columns; i++)
        {
            grid.ColumnStyles.Add(
                new ColumnStyle(
                    SizeType.Percent, 100f / columns));
        }

        for (int i = 0; i < rows; i++)
        {
            grid.RowStyles.Add(
                new RowStyle(SizeType.AutoSize));
        }

        return grid;
    }

    // 공통 섹션 제목
    private static Label CreateSectionTitle(string text)
    {
        return new Label
        {
            Text = text,
            AutoSize = true,
            ForeColor = UiTheme.TextPrimary,
            Font = UiTheme.CreateSectionFont(),
            Margin = new Padding(0, 0, 0, 8)
        };
    }

    // 기존 결과값의 표시 속성만 변경
    private static void PrepareValue(
        Label label,
        float size,
        bool bold)
    {
        label.AutoSize = true;
        label.MaximumSize = Size.Empty;
        label.MinimumSize = Size.Empty;
        label.Dock = DockStyle.Fill;
        label.AutoEllipsis = false;
        label.Margin = new Padding(4, 2, 4, 6);

        label.Font = new Font(
            "Malgun Gothic",
            size,
            bold ? FontStyle.Bold : FontStyle.Regular);

        label.ForeColor = UiTheme.TextPrimary;
    }

    // 자동 높이 행 추가
    private static void AddAutoRow(
        TableLayoutPanel panel,
        Control control)
    {
        UiLayoutHelper.AddRow(
            panel, control, SizeType.AutoSize);

        if (control is Label label)
            BindLabelWidth(panel, label);
    }

    private static void AddWrappedRow(
        TableLayoutPanel panel,
        Label label)
    {
        AddAutoRow(panel, label);
    }

    // 긴 문자열이 다른 카드 영역을 침범하지 않도록 제한
    private static void BindLabelWidth(
        Control parent,
        Label label)
    {
        void UpdateWidth()
        {
            int width = Math.Max(
                100,
                parent.ClientSize.Width -
                parent.Padding.Horizontal -
                label.Margin.Horizontal - 4);

            if (label.MaximumSize.Width != width)
            {
                label.MaximumSize =
                    new Size(width, 0);
            }
        }

        parent.SizeChanged += (_, _) =>
            UpdateWidth();

        UpdateWidth();
    }

    // 상태 카드의 기존 값과 제목을 분리
    private static void AddStatusCard(
        TableLayoutPanel grid,
        int column,
        string caption,
        Label value)
    {
        var card = CreateStack(true);

        card.Margin = new Padding(3);
        card.MinimumSize = new Size(0, 100);

        AddAutoRow(card,
            UiControlFactory.CreateLabel(caption, true));

        PrepareValue(value, 13, true);

        AddAutoRow(card, value);

        grid.Controls.Add(card, column, 0);
    }
}
