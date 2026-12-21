package com.ghostdeveloper.spdecode

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Store visibility is server-owned: a priced plan the server delivers is
 * visible even while disabled; it is buyable only when the server sale is
 * active and the build may sell (Play builds keep public sale off). */
class NativeStoreCatalogTest {
    private fun catalog(
        live:Boolean=true,auth:Boolean=true,
        adFree:StoreAdFreeOffer?=StoreAdFreeOffer(100,3,true,listOf("stripe"),mapOf("USD" to 100)),
        credits:List<StoreCreditOffer> = listOf(
            StoreCreditOffer("1c",1,100,true,mapOf("USD" to 100),listOf("stripe")),
            StoreCreditOffer("5c",5,500,true,mapOf("USD" to 500),listOf("stripe"))),
        api:List<StoreApiOffer> = listOf(
            StoreApiOffer("1m",30,900,true,mapOf("USD" to 900),listOf("paypal"))),
        creditsVersion:Int=2,apiVersion:Int=4
    )=NativeStoreCatalog(adFree,credits,api,creditsVersion,apiVersion,auth,live)

    @Test fun deliveredPlanStaysVisibleWhileServerSaleDisabled() {
        val disabled=catalog(live=false,auth=false,
            adFree=StoreAdFreeOffer(100,3,false,emptyList(),mapOf("USD" to 100)))
        assertNotNull(disabled.adFree)
        assertEquals(100,disabled.adFree!!.priceCents)
        assertFalse(disabled.adFreeSaleEnabled(disabled.adFree!!,buildAllows=true))
        assertTrue(disabled.creditPacks.isNotEmpty())
        assertFalse(disabled.creditSaleEnabled(disabled.creditPacks.first(),buildAllows=true))
        assertTrue(disabled.apiPlans.isNotEmpty())
        assertFalse(disabled.apiSaleEnabled(disabled.apiPlans.first(),buildAllows=true))
    }

    @Test fun enabledOnlyWhenServerActiveAndBuildAllows() {
        val active=catalog()
        assertTrue(active.adFreeSaleEnabled(active.adFree!!,buildAllows=true))
        assertTrue(active.creditSaleEnabled(active.creditPacks.first(),buildAllows=true))
        assertTrue(active.apiSaleEnabled(active.apiPlans.first(),buildAllows=true))
        // Play build: plan and price stay visible, Buy stays disabled.
        assertFalse(active.adFreeSaleEnabled(active.adFree!!,buildAllows=false))
        assertFalse(active.creditSaleEnabled(active.creditPacks.first(),buildAllows=false))
        assertFalse(active.apiSaleEnabled(active.apiPlans.first(),buildAllows=false))
        assertNotNull(active.adFree)
        assertEquals(2,active.creditPacks.size)
    }

    @Test fun playBuildConditionIsNotRemoved() {
        val active=catalog()
        assertEquals(active.live&&active.authEnabled&&!BuildConfig.SPDECODE_PLAY_UPDATES,
            active.publicSalesOpen)
        if(BuildConfig.SPDECODE_PLAY_UPDATES){
            assertFalse(active.publicSalesOpen)
            assertTrue(active.purchasableCreditPacks.isEmpty())
            assertTrue(active.purchasableApiPlans.isEmpty())
            assertEquals(null,active.adFreeForSale)
        }
    }

    @Test fun providerAndCurrencyMustBeCompatible() {
        val noProvider=catalog(adFree=StoreAdFreeOffer(100,3,true,emptyList(),mapOf("USD" to 100)))
        assertFalse(noProvider.adFreeSaleEnabled(noProvider.adFree!!,buildAllows=true))
        val mercadoUsd=catalog(adFree=StoreAdFreeOffer(100,3,true,
            listOf("mercadopago"),mapOf("USD" to 100)))
        assertFalse(mercadoUsd.adFreeSaleEnabled(mercadoUsd.adFree!!,buildAllows=true))
        val mercadoMxn=catalog(adFree=StoreAdFreeOffer(2000,3,true,
            listOf("mercadopago"),mapOf("MXN" to 2000)))
        assertTrue(mercadoMxn.adFreeSaleEnabled(mercadoMxn.adFree!!,buildAllows=true))
    }

    @Test fun unavailableOrUnversionedPlanIsVisibleButNotBuyable() {
        val unavailable=catalog(credits=listOf(
            StoreCreditOffer("10c",10,1000,false,mapOf("USD" to 1000),listOf("stripe"))))
        assertEquals(1,unavailable.creditPacks.size)
        assertFalse(unavailable.creditSaleEnabled(unavailable.creditPacks.first(),buildAllows=true))
        val unversioned=catalog(creditsVersion=0)
        assertFalse(unversioned.creditSaleEnabled(unversioned.creditPacks.first(),buildAllows=true))
    }

    @Test fun serverPricesAreShownAsDelivered() {
        // Whatever the server sends is what the app shows; no local price.
        val custom=catalog(credits=listOf(
            StoreCreditOffer("1c",1,123,true,mapOf("USD" to 123),listOf("stripe"))))
        assertEquals(123,custom.creditPacks.first().prices["USD"])
        assertTrue(custom.creditSaleEnabled(custom.creditPacks.first(),buildAllows=true))
    }
}
