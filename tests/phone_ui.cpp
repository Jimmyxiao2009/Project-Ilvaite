#include "../YtFlowApp/PhoneUi.h"
#include <cassert>

int main()
{
    using namespace PhoneUi;
    auto key = SearchKey(L"香港 HK-02\nOffice");
    assert(key.find(SearchKey(L"HK-02")) != std::wstring::npos);
    assert(key.find(SearchKey(L"香港")) == 0);
    assert(key.find(SearchKey(L"OFFICE")) != std::wstring::npos);
    assert(key.find(L"hk-03") == std::wstring::npos);
    assert(key.find(L"") == 0);

    assert(Rate(1500, 500, 1000) == 1000);
    assert(Rate(1500, 500, 1250) == 800);
    assert(Rate(1000, 500, 500) == 1000);
    assert(Rate(500, 500, 1000) == 0);
    assert(Rate(500, 1000, 1000) == 0);
    assert(Rate(500, 0, 0) == 0);
    assert(Rate(500, 0, 3001) == 0);
}
