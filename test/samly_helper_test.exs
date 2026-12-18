defmodule SamlyHelperTest do
  use ExUnit.Case, async: true

  alias Samly.Helper

  @malformed_xml Base.encode64("<samlp:Response><saml:Assertion></samlp:Response>")

  test "returns an error for a sign-in response that isn't well-formed XML" do
    assert {:error, {:invalid_response, "malformed XML"}} = Helper.decode_idp_auth_resp(nil, nil, @malformed_xml)
  end

  test "returns an error for a sign-out response that isn't well-formed XML" do
    assert {:error, :invalid_request} = Helper.decode_idp_signout_resp(nil, nil, @malformed_xml)
  end

  test "returns an error for a sign-out request that isn't well-formed XML" do
    assert {:error, :invalid_request} = Helper.decode_idp_signout_req(nil, nil, @malformed_xml)
  end
end
