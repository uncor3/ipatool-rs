use std::collections::HashMap;

use crate::client::AppleClient;
use crate::error::{ClientError, StoreError};
use crate::model::Account;

const MAX_PURCHASE_ATTEMPTS: u32 = 3;

pub async fn purchase(
    client: &AppleClient,
    app_id: i64,
    account: &Account,
) -> Result<(), ClientError> {
    let needs_bag = client
        .store_bag
        .lock()
        .map_err(|_| ClientError::Sap("Store bag lock poisoned".into()))?
        .is_none();
    if needs_bag {
        super::bag::fetch_bag(client).await?;
    }
    let account = account.clone();
    for attempt in 0..MAX_PURCHASE_ATTEMPTS {
        let result = match try_purchase_once(client, app_id, &account, "STDQ").await {
            Err(ClientError::Store(StoreError::TemporarilyUnavailable)) => {
                tracing::info!("STDQ unavailable, trying GAME pricing");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                try_purchase_once(client, app_id, &account, "GAME").await
            }
            other => other,
        };

        match result {
            Err(ClientError::Store(StoreError::TemporarilyUnavailable))
                if attempt + 1 < MAX_PURCHASE_ATTEMPTS =>
            {
                let delay = 5 * (attempt as u64 + 1);
                tracing::warn!(
                    attempt = attempt + 1,
                    delay,
                    "temporarily unavailable, retrying"
                );
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            }
            other => return other,
        }
    }
    Err(ClientError::Store(StoreError::TemporarilyUnavailable))
}

async fn try_purchase_once(
    client: &AppleClient,
    app_id: i64,
    account: &Account,
    pricing_parameters: &str,
) -> Result<(), ClientError> {
    let mut account = account.clone();
    let mut storefront_recovered = false;
    let mut terms_accepted = false;
    loop {
        let url = buy_url(&account);

        let mut body = plist::Dictionary::new();
        body.insert("appExtVrsId".into(), plist::Value::String("0".into()));
        body.insert(
            "hasAskedToFulfillPreorder".into(),
            plist::Value::String("true".into()),
        );
        body.insert(
            "hasDoneAgeCheck".into(),
            plist::Value::String("true".into()),
        );
        body.insert(
            "buyWithoutAuthorization".into(),
            plist::Value::String("true".into()),
        );
        body.insert(
            "hasBeenAuthedForBuy".into(),
            plist::Value::String("true".into()),
        );
        body.insert(
            "guid".into(),
            plist::Value::String(client.guid().to_string()),
        );
        body.insert("needDiv".into(), plist::Value::String("0".into()));
        body.insert(
            "origPage".into(),
            plist::Value::String(format!("Software-{app_id}")),
        );
        body.insert(
            "origPageLocation".into(),
            plist::Value::String("Buy".into()),
        );
        body.insert("price".into(), plist::Value::String("0".into()));
        body.insert(
            "pricingParameters".into(),
            plist::Value::String(pricing_parameters.into()),
        );
        body.insert("productType".into(), plist::Value::String("C".into()));
        body.insert(
            "salableAdamId".into(),
            plist::Value::String(app_id.to_string()),
        );

        let mut body_bytes = Vec::new();
        plist::to_writer_xml(&mut body_bytes, &body)
            .map_err(|e| ClientError::UnexpectedResponse(format!("plist serialize: {e}")))?;

        let request = client
            .http()
            .post(&url)
            .header("Content-Type", "application/x-apple-plist")
            .header("iCloud-DSID", &account.directory_services_id)
            .header("X-Dsid", &account.directory_services_id)
            .header("X-Apple-Store-Front", &account.store_front)
            .header("X-Token", &account.password_token)
            .body(body_bytes)
            .build()?;
        let resp = client
            .store_send(
                "purchase",
                request,
                Some(body),
                None,
                crate::store::RequestOptions::PLIST,
            )
            .await?;

        let status = resp.status();
        let resp_body = resp.bytes().await?;
        tracing::debug!(
            len = resp_body.len(),
            pricing = pricing_parameters,
            "purchase response body"
        );
        let dict: HashMap<String, plist::Value> =
            crate::client::plist_xml::parse_plist_response(&resp_body)?;

        if status == reqwest::StatusCode::OK
            && !storefront_recovered
            && let Some(corrected) =
                super::storefront::purchase_correction(&dict, &account.store_front)
        {
            client
                .save_account_storefront(&account.directory_services_id, &corrected)
                .await?;
            account.store_front = corrected;
            storefront_recovered = true;
            continue;
        }
        let requires_terms = dict.get("jingleDocType").and_then(plist::Value::as_string)
            == Some("buyProductFailure")
            && dict
                .get("action")
                .and_then(plist::Value::as_dictionary)
                .is_some_and(|action| {
                    action.get("kind").and_then(plist::Value::as_string) == Some("Goto")
                        && action
                            .get("url")
                            .and_then(plist::Value::as_string)
                            .is_some_and(super::terms::terms_page)
                });
        if status == reqwest::StatusCode::OK && requires_terms {
            if terms_accepted {
                return Err(ClientError::UnexpectedResponse(
                    "Apple still requires terms acceptance after confirmation".into(),
                ));
            }
            super::terms::accept(client, &account).await?;
            terms_accepted = true;
            continue;
        }
        if let Some(err) = StoreError::from_plist_dict(&dict) {
            match err {
                StoreError::LicenseAlreadyExists => {
                    tracing::info!("license already exists");
                    return Ok(());
                }
                other => return Err(ClientError::Store(other)),
            }
        }

        if status != reqwest::StatusCode::OK
            || dict.get("jingleDocType").and_then(plist::Value::as_string)
                != Some("purchaseSuccess")
            || dict.get("status").and_then(plist::Value::as_signed_integer) != Some(0)
        {
            return Err(ClientError::UnexpectedResponse(
                "Apple did not confirm a successful purchase".into(),
            ));
        }
        return Ok(());
    }
}

fn buy_url(account: &Account) -> String {
    let host = match &account.pod {
        Some(pod) => format!("p{pod}-buy.itunes.apple.com"),
        None => "buy.itunes.apple.com".to_string(),
    };
    format!("https://{host}/WebObjects/MZFinance.woa/wa/buyProduct")
}
