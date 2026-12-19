/* Test-only identifiers matching the saved wire-format register inventory.
 * These constants provide mock inputs and do not establish hardware behaviour.
 */
#ifndef ERA_PORTABLE_RADIO_TEST_REGISTERS_H
#define ERA_PORTABLE_RADIO_TEST_REGISTERS_H
#define SYS_CFG_ID 0x10u
#define CHAN_CTRL_ID 0x10014u
#define STS_CFG0_ID 0x20000u
#define STS_CONFIG_LO_ID 0xe0012u
#define STS_CONFIG_HI_ID 0xe0016u
#define CIA_CONF_ID 0xe0000u
#define DGC_CFG_ID 0x30018u
#define DGC_CFG0_ID 0x3001cu
#define DGC_CFG1_ID 0x30020u
#define DGC_LUT_0_CFG_ID 0x30038u
#define DGC_LUT_1_CFG_ID 0x3003cu
#define DGC_LUT_2_CFG_ID 0x30040u
#define DGC_LUT_3_CFG_ID 0x30044u
#define DGC_LUT_4_CFG_ID 0x30048u
#define DGC_LUT_5_CFG_ID 0x3004cu
#define DGC_LUT_6_CFG_ID 0x30050u
#define DTUNE0_ID 0x60000u
#define DTUNE3_ID 0x6000cu
#define IP_CONFIG_LO_ID 0xe000cu
#define TX_POWER_ID 0x1000cu
#define PLL_CFG_ID 0x90000u
#define XTAL_ID 0x90014u
#define TX_CTRL_LO_ID 0x70018u
#define TX_CTRL_HI_ID 0x7001cu
#define DGC_DBG_ID 0x30060u
#define STS_KEY0_ID 0x2000cu
#define STS_IV0_ID 0x2001cu
#define DX_TIME_ID 0x2cu
#endif
