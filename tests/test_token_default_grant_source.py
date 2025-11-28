def test_token_file_defaults_to_client_credentials():
    # This test verifies the source code for token endpoint specifies the
    # default grant_type to Form("client_credentials") so the endpoint
    # doesn't require explicit grant_type from clients.
    with open("app/routes/token.py", "r", encoding="utf-8") as fh:
        src = fh.read()
    assert 'grant_type: str = Form("client_credentials")' in src or (
        "grant_type: str = Form('client_credentials')" in src
    )
