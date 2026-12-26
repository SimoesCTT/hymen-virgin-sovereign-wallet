package com.simoesctt.virginwallet

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultRulesTest {
    @Test fun freeLimit() {
        assertTrue(VaultRules.canAdd(0, pro = false))
        assertTrue(VaultRules.canAdd(VaultRules.FREE_ENTRY_LIMIT - 1, pro = false))
        assertFalse(VaultRules.canAdd(VaultRules.FREE_ENTRY_LIMIT, pro = false))
    }
    @Test fun proUnlimited() {
        assertTrue(VaultRules.canAdd(10_000, pro = true))
    }
    @Test fun upsellNamesPriceAndSupport() {
        val u = VaultRules.upsell()
        assertTrue(u.contains("US$9/month"))
        assertTrue(u.contains(VaultRules.SUPPORT_EMAIL))
    }
}
