//! Apple's bag-advertised account terms flow, matching Go's purchase recovery.
use super::storefront::buy_host;
use crate::{
    client::AppleClient,
    error::{ClientError, StoreError},
    model::Account,
};
use serde::Deserialize;
use url::Url;
fn invalid(message: &str) -> ClientError {
    ClientError::UnexpectedResponse(message.into())
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TermsResult {
    status: Option<i64>,
    terms_version_id: Option<serde_json::Value>,
    latest_terms_version_id: Option<serde_json::Value>,
    #[serde(default)]
    is_current: bool,
    #[serde(default)]
    error_message_key: String,
}
fn validate_url(raw: &str) -> Result<Url, ClientError> {
    let url = Url::parse(raw).map_err(|_| invalid("invalid terms endpoint"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port().is_some_and(|p| p != 443)
        || url.path().contains('%')
    {
        return Err(invalid("invalid terms endpoint"));
    }
    Ok(url)
}
pub(crate) fn terms_page(raw: &str) -> bool {
    validate_url(raw).is_ok_and(|u|buy_host(u.host_str().unwrap_or(""))&&u.path()=="/WebObjects/MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/termsPage")
}
fn endpoint(raw: &str, pod: Option<&str>, acceptance: bool) -> Result<Url, ClientError> {
    let mut url = validate_url(raw)?;
    if !acceptance {
        if url.host_str() != Some("amp-account.itunes.apple.com")
            || url.path() != "/account/terms/info"
        {
            return Err(invalid("unsupported terms information endpoint"));
        }
    } else {
        if !buy_host(url.host_str().unwrap_or(""))
            || ![
                "/account/terms",
                "/WebObjects/MZFinance.woa/wa/termsCheckSrv",
            ]
            .contains(&url.path())
        {
            return Err(invalid("unsupported terms acceptance endpoint"));
        }
        if url.host_str() == Some("buy.itunes.apple.com")
            && let Some(pod) = pod.filter(|p| !p.is_empty())
        {
            let host = format!("p{pod}-buy.itunes.apple.com");
            if !buy_host(&host) {
                return Err(invalid("invalid account pod for terms acceptance"));
            }
            url.set_host(Some(&host))
                .map_err(|_| invalid("invalid terms host"))?;
        }
    }
    Ok(url)
}
fn version(result: &TermsResult) -> Result<u64, ClientError> {
    result
        .latest_terms_version_id
        .as_ref()
        .filter(|v| !v.is_null())
        .or(result.terms_version_id.as_ref())
        .and_then(serde_json::Value::as_u64)
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("Apple returned an invalid terms version"))
}
fn check(status: reqwest::StatusCode, body: &[u8]) -> Result<TermsResult, ClientError> {
    let result: TermsResult =
        serde_json::from_slice(body).map_err(|_| invalid("invalid terms response"))?;
    if result.error_message_key == "MZFinance.TermsCheckLoginRequired" {
        return Err(ClientError::Store(StoreError::PasswordTokenExpired));
    }
    if status != reqwest::StatusCode::OK || result.status != Some(0) {
        return Err(invalid("Apple did not return successful terms status"));
    }
    Ok(result)
}
async fn send(
    client: &AppleClient,
    account: &Account,
    url: Url,
    body: Option<Vec<u8>>,
) -> Result<TermsResult, ClientError> {
    let mut request = client
        .http()
        .request(
            if body.is_some() {
                reqwest::Method::POST
            } else {
                reqwest::Method::GET
            },
            url,
        )
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .header("X-Dsid", &account.directory_services_id)
        .header("iCloud-DSID", &account.directory_services_id)
        .header("X-Token", &account.password_token)
        .header("X-Apple-Store-Front", &account.store_front)
        .timeout(std::time::Duration::from_secs(30));
    if let Some(body) = body {
        request = request.body(body);
    }
    let response = client
        .store_send(
            "request",
            request.build()?,
            None,
            None,
            crate::store::RequestOptions::JSON,
        )
        .await?;
    let status = response.status();
    let data = response.bytes().await?;
    if data.len() > 1 << 20 {
        return Err(invalid("terms response exceeds limit"));
    }
    check(status, &data)
}
pub(crate) async fn accept(client: &AppleClient, account: &Account) -> Result<(), ClientError> {
    if !account
        .directory_services_id
        .parse::<u64>()
        .is_ok_and(|n| n > 0)
    {
        return Err(invalid(
            "account identifier is required for terms acceptance",
        ));
    }
    let country = client.storefront_country(&account.store_front).await?;
    // Resolve current service endpoints instead of following the purchase dialog URL.
    let bag = super::bag::fetch_url_bag(client).await?;
    let value = |key: &str| {
        bag.get(key)
            .and_then(plist::Value::as_string)
            .ok_or_else(|| invalid("missing terms endpoint in bag"))
    };
    let mut info = endpoint(
        value("getTermsByCountryAndTypeSrv")?,
        account.pod.as_deref(),
        false,
    )?;
    let accept = endpoint(value("terms-check")?, account.pod.as_deref(), true)?;
    info.query_pairs_mut()
        .append_pair("cc", &country)
        .append_pair("termsType", "MZStore.NewTermsAndConditionsStatement");
    let result = send(client, account, info, None).await?;
    let version = version(&result)?;
    let body = serde_json::to_vec(
        &serde_json::json!({"id":account.directory_services_id,"accepted":version}),
    )
    .map_err(|_| invalid("failed to encode terms acceptance"))?;
    if !send(client, account, accept, Some(body)).await?.is_current {
        return Err(invalid("Apple did not confirm acceptance of current terms"));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_known_terms_endpoints() {
        assert_eq!(
            endpoint(
                "https://buy.itunes.apple.com/account/terms",
                Some("12"),
                true
            )
            .unwrap()
            .host_str(),
            Some("p12-buy.itunes.apple.com")
        );
        assert!(
            endpoint(
                "https://buy.itunes.apple.com/account/terms",
                Some("12.evil"),
                true
            )
            .is_err()
        );
        assert!(endpoint("https://evil.example/account/terms/info", None, false).is_err());
        assert!(!terms_page(
            "https://evil-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/termsPage"
        ));
    }
    #[test]
    fn requires_numeric_terms_and_confirmation_status() {
        let good = check(
            reqwest::StatusCode::OK,
            br#"{"status":0,"latestTermsVersionId":42}"#,
        )
        .unwrap();
        assert_eq!(version(&good).unwrap(), 42);
        let string = check(
            reqwest::StatusCode::OK,
            br#"{"status":0,"latestTermsVersionId":"42"}"#,
        )
        .unwrap();
        assert!(version(&string).is_err());
        assert!(check(reqwest::StatusCode::OK, br#"{"latestTermsVersionId":42}"#).is_err());
        assert!(matches!(
            check(
                reqwest::StatusCode::OK,
                br#"{"errorMessageKey":"MZFinance.TermsCheckLoginRequired"}"#
            ),
            Err(ClientError::Store(StoreError::PasswordTokenExpired))
        ));
    }
}
