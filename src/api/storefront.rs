//! Dynamic Store country discovery and account-country recovery, ported from Go.
use crate::{client::AppleClient, error::ClientError};
use std::collections::HashMap;
use url::Url;

#[derive(Default)]
pub(crate) struct Storefronts {
    countries: HashMap<String, String>,
    complete: bool,
}
fn invalid(message: &str) -> ClientError {
    ClientError::UnexpectedResponse(message.into())
}
fn identifier(value: &str) -> &str {
    value.trim().split([',', '-']).next().unwrap_or("")
}
fn valid_id(id: &str) -> bool {
    id.parse::<i64>()
        .is_ok_and(|n| n > 0 && n.to_string() == id)
}
fn valid_country(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())
}
fn apple_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && url.port().is_none_or(|p| p == 443)
        && url
            .host_str()
            .is_some_and(|h| h == "apple.com" || h.ends_with(".apple.com"))
}
fn scalar(value: &plist::Value) -> Option<String> {
    match value {
        plist::Value::String(s) => Some(s.clone()),
        plist::Value::Integer(n) => Some(n.to_string()),
        _ => None,
    }
}
impl Storefronts {
    fn find(&self, id: &str, country: &str) -> Option<(String, String)> {
        if !id.is_empty() {
            self.countries.get(id).map(|c| (id.into(), c.clone()))
        } else {
            self.countries
                .iter()
                .find(|(_, c)| c.as_str() == country)
                .map(|(id, c)| (id.clone(), c.clone()))
        }
    }
    fn scoped(
        &mut self,
        bag: &plist::Dictionary,
        id: &str,
        country: &str,
    ) -> Option<(String, String)> {
        let found_id = bag.get("storeFrontId").and_then(scalar)?;
        let code = bag
            .get("currentStorefrontCountryCodeISO2A")?
            .as_string()?
            .trim()
            .to_ascii_uppercase();
        // Apple can echo an unknown ID while defaulting to the US. Trust only
        // the scoped bag's validated identity, never its response header.
        if !valid_id(&found_id)
            || !valid_country(&code)
            || (!id.is_empty() && found_id != id)
            || (!country.is_empty() && code != country)
        {
            return None;
        }
        self.countries.insert(found_id.clone(), code.clone());
        Some((found_id, code))
    }
}
impl AppleClient {
    async fn discover_storefront(
        &self,
        storefront: &str,
        country: &str,
    ) -> Result<(String, String), ClientError> {
        let id = identifier(storefront);
        let mut mappings = self.storefronts.lock().await;
        if let Some(found) = mappings.find(id, country) {
            return Ok(found);
        }
        let mut request = self
            .auth_http
            .get("https://init.itunes.apple.com/bag.xml")
            .query(&[("ix", "6")]);
        if !id.is_empty() {
            request = request.header("X-Apple-Store-Front", storefront.trim());
        } else {
            request = request.query(&[("cc", country)]);
        }
        let response = request
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await?
            .error_for_status()?;
        let bytes = bounded_body(response).await?;
        let bag: plist::Dictionary = crate::client::plist_xml::parse_plist_response(&bytes)?;
        if let Some(found) = mappings.scoped(&bag, id, country) {
            return Ok(found);
        }
        if !mappings.complete {
            let endpoint = bag
                .get("urlBag")
                .and_then(plist::Value::as_dictionary)
                .and_then(|b| b.get("available-storefronts"))
                .or_else(|| bag.get("available-storefronts"))
                .and_then(plist::Value::as_string)
                .ok_or_else(|| invalid("missing available-storefronts endpoint"))?;
            let url = Url::parse(endpoint)
                .map_err(|_| invalid("invalid available-storefronts endpoint"))?;
            if !apple_url(&url) {
                return Err(invalid("untrusted available-storefronts endpoint"));
            }
            let response = self
                .auth_http
                .get(url)
                .header("Accept", "application/xml")
                .timeout(std::time::Duration::from_secs(30))
                .send()
                .await?
                .error_for_status()?;
            let bytes = bounded_body(response).await?;
            let list: plist::Dictionary = crate::client::plist_xml::parse_plist_response(&bytes)?;
            let mut found = HashMap::new();
            if let Some(entries) = list.get("storefronts").and_then(plist::Value::as_array) {
                for entry in entries.iter().filter_map(plist::Value::as_dictionary) {
                    let Some(id) = entry.get("id").and_then(scalar) else {
                        continue;
                    };
                    let Some(code) = entry.get("country-code").and_then(plist::Value::as_string)
                    else {
                        continue;
                    };
                    let code = code.trim().to_ascii_uppercase();
                    if valid_id(&id) && valid_country(&code) {
                        found.insert(id, code);
                    }
                }
            }
            if found.is_empty() {
                return Err(invalid(
                    "available-storefronts response contains no storefronts",
                ));
            }
            for (id, code) in found {
                mappings.countries.entry(id).or_insert(code);
            }
            mappings.complete = true;
        }
        mappings
            .find(id, country)
            .ok_or_else(|| invalid("requested storefront mapping was not found"))
    }
    pub(crate) async fn storefront_country(&self, storefront: &str) -> Result<String, ClientError> {
        if !valid_id(identifier(storefront)) {
            return Err(invalid("invalid storefront identifier"));
        }
        Ok(self.discover_storefront(storefront, "").await?.1)
    }
    pub(crate) async fn storefront_id(&self, country: &str) -> Result<String, ClientError> {
        let country = country.trim().to_ascii_uppercase();
        if !valid_country(&country) {
            return Err(invalid("invalid storefront country"));
        }
        Ok(self.discover_storefront("", &country).await?.0)
    }
    pub(crate) async fn save_account_storefront(
        &self,
        dsid: &str,
        storefront: &str,
    ) -> Result<(), ClientError> {
        // Share the login lock so a correction never overwrites fresh tokens.
        let _lock = self.auth_state.lock().await;
        let store = self
            .credentials
            .as_ref()
            .ok_or_else(|| invalid("saved account is required for storefront recovery"))?;
        let mut account = store
            .load_account()
            .map_err(|_| invalid("failed to load account for storefront recovery"))?
            .filter(|a| !dsid.is_empty() && a.directory_services_id == dsid)
            .ok_or_else(|| invalid("saved account changed during storefront recovery"))?;
        account.store_front = storefront.into();
        store
            .store_account(&account)
            .map_err(|_| invalid("failed to save corrected account storefront"))
    }
}
pub(crate) async fn bounded_body(mut response: reqwest::Response) -> Result<Vec<u8>, ClientError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > 1 << 20 {
            return Err(invalid("Store discovery response exceeds size limit"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
pub(crate) fn buy_host(host: &str) -> bool {
    host == "buy.itunes.apple.com"
        || host
            .strip_suffix("-buy.itunes.apple.com")
            .and_then(|p| p.strip_prefix('p'))
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}
pub(crate) fn purchase_correction(
    dict: &HashMap<String, plist::Value>,
    current: &str,
) -> Option<String> {
    if dict.get("failureType")?.as_string()? != "-128"
        || dict
            .get("metrics")?
            .as_dictionary()?
            .get("dialogId")?
            .as_string()?
            != "MZCommerce.CountryMismatch"
    {
        return None;
    }
    let action = dict
        .get("dialog")?
        .as_dictionary()?
        .get("okButtonAction")?
        .as_dictionary()?;
    if action.get("kind")?.as_string()? != "Goto" {
        return None;
    }
    let raw = action.get("url")?.as_string()?;
    let url = Url::parse(raw).ok()?;
    if !apple_url(&url)
        || url.host_str() != Some("itunes.apple.com")
        || url.path() != "/WebObjects/MZStore.woa/wa/resetAndRedirect"
        || url.path().contains('%')
    {
        return None;
    }
    let ids: Vec<_> = url
        .query_pairs()
        .filter(|(k, _)| k == "dsf")
        .map(|(_, v)| v.into_owned())
        .collect();
    if ids.len() != 1
        || !valid_id(&ids[0])
        || ids[0].parse::<u32>().is_err()
        || ids[0] == identifier(current)
    {
        return None;
    }
    let current = current.trim();
    Some(format!(
        "{}{}",
        ids[0],
        &current[identifier(current).len()..]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_bags_must_match_the_requested_country_and_id() {
        let mut mappings = Storefronts::default();
        let mut bag = plist::Dictionary::new();
        bag.insert("storeFrontId".into(), "143441".into());
        bag.insert("currentStorefrontCountryCodeISO2A".into(), "US".into());
        assert!(mappings.scoped(&bag, "143442", "").is_none());
        assert!(mappings.scoped(&bag, "", "GB").is_none());
        assert_eq!(mappings.scoped(&bag, "143441", "").unwrap().1, "US");
    }
    #[test]
    fn pod_hosts_cannot_escape_apple() {
        for host in ["buy.itunes.apple.com", "p12-buy.itunes.apple.com"] {
            assert!(buy_host(host));
        }
        for host in [
            "evil-buy.itunes.apple.com",
            "p-buy.itunes.apple.com",
            "p12-buy.itunes.apple.com.evil",
        ] {
            assert!(!buy_host(host));
        }
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    fn response(url: &str) -> HashMap<String, plist::Value> {
        let action = plist::Dictionary::from_iter([
            ("kind", plist::Value::String("Goto".into())),
            ("url", plist::Value::String(url.into())),
        ]);
        let dialog =
            plist::Dictionary::from_iter([("okButtonAction", plist::Value::Dictionary(action))]);
        let metrics = plist::Dictionary::from_iter([(
            "dialogId",
            plist::Value::String("MZCommerce.CountryMismatch".into()),
        )]);
        HashMap::from([
            ("failureType".into(), "-128".into()),
            ("dialog".into(), dialog.into()),
            ("metrics".into(), metrics.into()),
        ])
    }
    #[test]
    fn country_correction_retains_language_suffix_and_rejects_arbitrary_urls() {
        let base = "https://itunes.apple.com/WebObjects/MZStore.woa/wa/resetAndRedirect";
        assert_eq!(
            purchase_correction(&response(&format!("{base}?dsf=143444")), "143441-1,29").as_deref(),
            Some("143444-1,29")
        );
        for url in [
            format!("{base}?dsf=143441"),
            format!("{base}?dsf=0143444"),
            format!("{base}?dsf=143444&dsf=143445"),
            "https://evil.example/?dsf=143444".into(),
        ] {
            assert!(purchase_correction(&response(&url), "143441-1,29").is_none());
        }
    }
}
