package main

import "testing"

/*
 * ★ 2026-11-25（用户「配置指示灯点击了显示已生效实际还是打开状态，假动作」）：
 *
 * legacyKeyForInstance 曾靠 loadMIoTSpec（云端规格缓存）反查 siid/piid，
 * 失败就静默返回 "" ⇒ LAN 分支被整段跳过 ⇒ 回落云端写 3.1，而台灯固件
 * 对 3.1 的云端写入不生效（只有老协议 set_wifi_led 才真正控制指示灯）。
 *
 * 这两条钉住"纯本地反查"的正确性：不联网也必须能定位到 legacy 属性。
 */
func TestLegacyKeyForInstanceResolvesLampInstances(t *testing.T) {
	const model = "chuangmi.plug.m3"
	cases := map[string]string{
		"switch":             "2.1", // 主开关 → set_power
		"indicator_light_on": "3.1", // 指示灯 → set_wifi_led
	}
	for inst, want := range cases {
		got := legacyKeyForInstance(model, inst)
		if got != want {
			t.Fatalf("实例 %q 应映射到 legacy 键 %q（实际 %q）—— 映射错了就会走云端写错属性",
				inst, want, got)
		}
		lp := legacyPropsOf(model)
		if e, ok := lp[got]; !ok || !e.Setter || e.Prop == "" {
			t.Fatalf("legacy 键 %q 必须是可写属性，实际 %+v", got, lp[got])
		}
	}
}

func TestLegacySwitchLikeCoversLampNotSensors(t *testing.T) {
	if !isLegacySwitchLike("chuangmi.plug.m3") {
		t.Fatalf("台灯是开关类，必须纳入周期轮询（否则物理操作平台感知不到）")
	}
	if isLegacySwitchLike("lumi.sensor_gas.mcn02") {
		t.Fatalf("传感器不该被当成开关类轮询（它走传感器分支）")
	}
}

func TestParseLegacyKey(t *testing.T) {
	if s, p, ok := parseLegacyKey("3.1"); !ok || s != 3 || p != 1 {
		t.Fatalf("3.1 应拆成 siid=3 piid=1，实际 %d %d %v", s, p, ok)
	}
	if _, _, ok := parseLegacyKey("bad"); ok {
		t.Fatalf("非法键必须返回 false")
	}
}
