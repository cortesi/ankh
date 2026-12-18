//! Admin changes require a sysadmin and a configured adapter before public
//! enrollment.

use super::*;

#[tokio::test]
async fn provider_gates_fail_closed_and_allow_independent_removal() -> ankh_db::Result<()> {
    with_seeded_harness(|harness,_| async move {
        let path="/admin/v1/providers";
        let response=harness.router().oneshot(empty_request(Method::GET,path,None)).await.unwrap();
        assert_eq!(response.status(),StatusCode::UNAUTHORIZED);

        let token=admin_token(&harness).await;
        let request=json_bearer_request(Method::POST,path,&json!({"operation":"set","provider":"google","sign_in":true,"link":true,"signup":false}),&token);
        let response=harness.router().oneshot(request).await.unwrap();
        assert_eq!(response.status(),StatusCode::BAD_REQUEST);

        let request=json_bearer_request(Method::POST,path,&json!({"operation":"password_removal","enabled":true}),&token);
        let response=harness.router().oneshot(request).await.unwrap();
        assert_eq!(response.status(),StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL],"no-store");

        let request=empty_bearer_request(Method::GET,path,&token);
        let response=harness.router().oneshot(request).await.unwrap();
        let (status,_,body)=read_response(response).await;
        assert_eq!(status,StatusCode::OK);
        let rows=parse_json(&body);
        let rows=rows.as_array().unwrap();
        assert_eq!(rows.len(),3);
        for row in rows {
            assert_eq!(row["removal"],row["provider"]=="password");
            assert_eq!(row["sign_in"],false);
        }
        Ok(())
    }).await
}
