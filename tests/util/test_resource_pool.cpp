/*
 * Copyright (C) 2023-2026 Ligero, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define BOOST_TEST_MODULE Resource_Pool_Tests
#include <boost/test/included/unit_test.hpp>

#include <cstddef>
#include <memory>
#include <utility>

#include <ligetron/util/resource_pool.hpp>

namespace {

struct counting_recycler {
    unsigned *count = nullptr;

    void operator()(int *value) const {
        ++*count;
        *value = 0;
    }
};

using pool_type = ligero::util::resource_pool<int, counting_recycler>;

static_assert(sizeof(pool_type::ptr) == 2 * sizeof(void *));

BOOST_AUTO_TEST_CASE(recycles_through_typed_unique_pointer) {
    unsigned recycle_count = 0;
    pool_type pool(1, counting_recycler{&recycle_count});

    int *first_address = nullptr;
    {
        auto value = pool.acquire_resource();
        first_address = value.get();
        *value = 42;

        BOOST_CHECK_EQUAL(pool.in_use_count(), 1u);
        BOOST_CHECK_EQUAL(pool.free_count(), 0u);
    }

    BOOST_CHECK_EQUAL(recycle_count, 1u);
    BOOST_CHECK_EQUAL(pool.in_use_count(), 0u);

    auto recycled = pool.acquire_resource();
    BOOST_CHECK_EQUAL(recycled.get(), first_address);
    BOOST_CHECK_EQUAL(*recycled, 0);
}

BOOST_AUTO_TEST_CASE(move_assignment_releases_the_previous_resource_once) {
    unsigned recycle_count = 0;
    pool_type pool(2, counting_recycler{&recycle_count});

    auto first = pool.acquire_resource();
    auto second = pool.acquire_resource();
    first = std::move(second);

    BOOST_CHECK_EQUAL(recycle_count, 1u);
    BOOST_CHECK(!second);
    BOOST_CHECK_EQUAL(pool.in_use_count(), 1u);

    first.reset();
    BOOST_CHECK_EQUAL(recycle_count, 2u);
    BOOST_CHECK_EQUAL(pool.in_use_count(), 0u);
}

BOOST_AUTO_TEST_CASE(converts_to_shared_ownership_without_erasing_first) {
    unsigned recycle_count = 0;
    pool_type pool(1, counting_recycler{&recycle_count});

    std::shared_ptr<int> shared;
    {
        auto unique = pool.acquire_resource();
        *unique = 7;
        shared = std::shared_ptr<int>{std::move(unique)};
        BOOST_CHECK(!unique);
    }

    BOOST_CHECK_EQUAL(*shared, 7);
    BOOST_CHECK_EQUAL(pool.in_use_count(), 1u);

    shared.reset();
    BOOST_CHECK_EQUAL(recycle_count, 1u);
    BOOST_CHECK_EQUAL(pool.in_use_count(), 0u);
}

} // namespace
