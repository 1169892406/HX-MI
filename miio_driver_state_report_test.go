package main

import (
	"os"
	"strings"
	"testing"
)

/*
 * ★ 2026-11-25 装机实测回归钉住两条路径的状态回报：
 *
 * 平台命令链（App/PC → 平台 → driver.command → execSpecDriven → writeBoolProp）
 * 此前写成功后**不回报状态行** ⇒ 指示灯实际已开关，界面恒「未知」。
 * 规则：任何一条"写成功"的路径都必须让平台状态行看到新值 —— 写侧与报侧不可分。
 */

func TestWriteBoolPropTakesInstanceAndReports(t *testing.T) {
	data, err := os.ReadFile("miio_driver.go")
	if err != nil {
		t.Fatalf("读源码失败: %v", err)
	}
	src := string(data)
	// ① 签名必须带 instance（状态回报按实例行对齐）
	if !strings.Contains(src, "func writeBoolProp(ctx *plugin.Context, d miioDevice, sessionID, ssecurity, deviceID string,\n\tsiid, piid int, on bool, label string, instance string) error {") {
		t.Fatalf("writeBoolProp 必须带 instance 参数（缺了就无法对齐实例行）")
	}
	// ② 成功路径必须回报 DeviceStatePublish
	if !strings.Contains(src, `stateBody = map[string]any{"switch": map[string]any{instance: stateVal}}`) {
		t.Fatalf("writeBoolProp 成功后必须按实例回报状态行")
	}
	// ③ execSpecDriven 两个分支都要把实例名传下去
	if got := strings.Count(src, "on, want, inst)"); got < 2 {
		t.Fatalf("精确匹配与退化匹配两个分支都要传实例名，实际 %d 处", got)
	}
}

func TestLegacySwitchSuccessPathReportsState(t *testing.T) {
	data, err := os.ReadFile("device_switch.go")
	if err != nil {
		t.Fatalf("读源码失败: %v", err)
	}
	src := string(data)
	// legacy 分支（老协议 set_wifi_led 成功）的 return 前必须有状态回报
	if !strings.Contains(src, "publishSwitchStateRow(ctx, d, in)\n\t\t\t\treturn json.Marshal(out)") {
		t.Fatalf("legacy 成功分支 return 前必须 publishSwitchStateRow（否则指示灯写了状态行不更新）")
	}
	// 回读真值后用真值回报
	if !strings.Contains(src, "in.Value = on") {
		t.Fatalf("回读成功后必须用设备真值回报（in.Value = on）")
	}
}
