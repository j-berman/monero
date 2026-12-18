// Copyright (c) 2024, The Monero Project
// 
// All rights reserved.
// 
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
// 
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
// 
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
// 
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
// 
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#include "curve_trees.h"

#include "common/threadpool.h"
#include "crypto/crypto.h"
#include "fcmp_pp_types.h"
#include "profile_tools.h"

#include <algorithm>
#include <cstring>


namespace fcmp_pp
{
namespace curve_trees
{
//----------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------
// Public helper functions
template<typename C>
typename C::Point get_new_parent(const std::unique_ptr<C> &curve, const typename C::Chunk &new_children)
{
    for (std::size_t i = 0; i < new_children.len; ++i)
        MTRACE("Hashing " << curve->to_string(new_children.buf[i]));

    return curve->hash_grow(
            curve->hash_init_point(),
            0,/*offset*/
            curve->zero_scalar(),
            new_children
        );
};
template Selene::Point get_new_parent<Selene>(const std::unique_ptr<Selene> &curve,
    const typename Selene::Chunk &new_children);
template Helios::Point get_new_parent<Helios>(const std::unique_ptr<Helios> &curve,
    const typename Helios::Chunk &new_children);
//----------------------------------------------------------------------------------------------------------------------
std::shared_ptr<CurveTreesV1> curve_trees_v1(const std::size_t selene_chunk_width, const std::size_t helios_chunk_width)
{
    std::unique_ptr<Selene> selene(new Selene());
    std::unique_ptr<Helios> helios(new Helios());
    return std::shared_ptr<CurveTreesV1>(
            new CurveTreesV1(
                std::move(selene),
                std::move(helios),
                selene_chunk_width,
                helios_chunk_width
            )
        );
};
//----------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------
// Static functions
//----------------------------------------------------------------------------------------------------------------------
// After hashing a layer of children points, convert those children x-coordinates into their respective cycle
// scalars, and prepare them to be hashed for the next layer
template<typename C_CHILD, typename C_PARENT>
static std::vector<typename C_PARENT::Scalar> next_child_scalars_from_children(const std::unique_ptr<C_CHILD> &c_child,
    const typename C_CHILD::Point *last_root,
    const LayerExtension<C_CHILD> &children)
{
    std::vector<typename C_PARENT::Scalar> child_scalars_out;
    child_scalars_out.reserve(1 + children.hashes.size());

    // If the existing root layer will become a middle layer, then we need to include the existing root as a normal
    // layer node and hash it.
    if (last_root != nullptr)
    {
        // If the children don't already include the existing root, then we need to include it to be hashed
        // - the children would include the existing root already if the existing root was updated in the child
        // layer (the start_idx would be 0)
        if (children.start_idx > 0)
        {
            MTRACE("Updating root layer and including the existing root in next children");
            child_scalars_out.emplace_back(c_child->point_to_cycle_scalar(*last_root));
        }
    }

    // Convert child points to scalars
    tower_cycle::extend_scalars_from_cycle_points<C_CHILD, C_PARENT>(c_child, children.hashes, child_scalars_out);

    return child_scalars_out;
};
//----------------------------------------------------------------------------------------------------------------------
template<typename C>
static void hash_first_chunk(const std::unique_ptr<C> &curve,
    const typename C::Scalar *old_last_child,
    const typename C::Point *old_last_parent,
    const std::size_t start_offset,
    const std::vector<typename C::Scalar> &new_child_scalars,
    const std::size_t chunk_size,
    typename C::Point &hash_out)
{
    // Prepare to hash
    const auto &existing_hash = old_last_parent != nullptr
        ? *old_last_parent
        : curve->hash_init_point();

    const auto &prior_child_after_offset = old_last_child != nullptr
        ? *old_last_child
        : curve->zero_scalar();

    CHECK_AND_ASSERT_THROW_MES(chunk_size <= new_child_scalars.size(),
        "hash_first_chunk: chunk size is larger than expected");
    const auto chunk_start = new_child_scalars.data();
    const typename C::Chunk chunk{chunk_start, chunk_size};

    MTRACE("First chunk existing_hash: " << curve->to_string(existing_hash) << " , start_offset: " << start_offset
        << " , prior_child_after_offset: " << curve->to_string(prior_child_after_offset));

    for (std::size_t i = 0; i < chunk_size; ++i)
        MTRACE("Hashing child in first chunk " << curve->to_string(chunk_start[i]));

    // Do the hash
    auto chunk_hash = curve->hash_grow(
            existing_hash,
            start_offset,
            prior_child_after_offset,
            chunk
        );

    MTRACE("First chunk result: " << curve->to_string(chunk_hash) << " , chunk_size: " << chunk_size);

    // We've got our hash
    hash_out = std::move(chunk_hash);
}
//----------------------------------------------------------------------------------------------------------------------
template<typename C>
static void hash_next_chunk(const std::unique_ptr<C> &curve,
    const std::size_t chunk_start_idx,
    const std::vector<typename C::Scalar> &new_child_scalars,
    const std::size_t chunk_size,
    typename C::Point &hash_out)
{
    CHECK_AND_ASSERT_THROW_MES((chunk_start_idx + chunk_size) <= new_child_scalars.size(),
        "hash_next_chunk: chunk size is larger than expected");
    const auto chunk_start = new_child_scalars.data() + chunk_start_idx;
    const typename C::Chunk chunk{chunk_start, chunk_size};

    for (std::size_t i = 0; i < chunk_size; ++i)
        MTRACE("Child chunk_start_idx " << chunk_start_idx << " hashing child " << curve->to_string(chunk_start[i]));

    auto chunk_hash = get_new_parent(curve, chunk);

    MTRACE("Child chunk_start_idx " << chunk_start_idx << " result: " << curve->to_string(chunk_hash)
        << " , chunk_size: " << chunk_size);

    // We've got our hash
    hash_out = std::move(chunk_hash);
}
//----------------------------------------------------------------------------------------------------------------------
// Hash chunks of a layer of new children, outputting the next layer's parents
template<typename C>
static LayerExtension<C> hash_children_chunks(const std::unique_ptr<C> &curve,
    const typename C::Scalar *old_last_child,
    const typename C::Point *old_last_parent,
    const std::size_t start_offset,
    const uint64_t next_parent_start_index,
    const std::vector<typename C::Scalar> &new_child_scalars,
    const std::size_t chunk_width)
{
    LayerExtension<C> parents_out;
    parents_out.start_idx                 = next_parent_start_index;
    parents_out.update_existing_last_hash = old_last_parent != nullptr;

    CHECK_AND_ASSERT_THROW_MES(!new_child_scalars.empty(), "empty child scalars");
    CHECK_AND_ASSERT_THROW_MES(chunk_width > start_offset, "start_offset must be smaller than chunk_width");

    // See how many children we need to fill up the existing last chunk
    const std::size_t first_chunk_size = std::min(new_child_scalars.size(), chunk_width - start_offset);

    CHECK_AND_ASSERT_THROW_MES(new_child_scalars.size() >= first_chunk_size, "unexpected first chunk size");

    const std::size_t n_chunks = 1 // first chunk
        + (new_child_scalars.size() - first_chunk_size) / chunk_width // middle chunks
        + (((new_child_scalars.size() - first_chunk_size) % chunk_width > 0) ? 1 : 0); // final chunk

    parents_out.hashes.resize(n_chunks);

    MTRACE("First chunk_size: "          << first_chunk_size
        << " , num new child scalars: "  << new_child_scalars.size()
        << " , start_offset: "           << start_offset
        << " , parent layer start idx: " << parents_out.start_idx
        << " , n chunks: "               << n_chunks);

    // Hash batches of chunks in parallel
    tools::threadpool& tpool = tools::threadpool::getInstanceForCompute();
    tools::threadpool::waiter waiter(tpool);
    const std::size_t n_threads = std::max<std::size_t>(1, tpool.get_max_concurrency());

    const std::size_t HASH_BATCH_SIZE = std::max<std::size_t>(1, (n_chunks / n_threads));
    for (std::size_t i = 0; i < n_chunks; i += HASH_BATCH_SIZE)
    {
        const std::size_t end = std::min(i + HASH_BATCH_SIZE, n_chunks);
        tpool.submit(&waiter,
            [
                &curve,
                &old_last_child,
                &old_last_parent,
                &new_child_scalars,
                &parents_out,
                start_offset,
                first_chunk_size,
                chunk_width,
                i,
                end
            ]()
            {
                for (std::size_t j = i; j < end; ++j)
                {
                    auto &hash_out = parents_out.hashes[j];

                    // Hash the first chunk
                    if (j == 0)
                    {
                        hash_first_chunk(curve,
                            old_last_child,
                            old_last_parent,
                            start_offset,
                            new_child_scalars,
                            first_chunk_size,
                            hash_out);
                        continue;
                    }

                    const std::size_t chunk_start = j * chunk_width;

                    CHECK_AND_ASSERT_THROW_MES(chunk_start > start_offset, "unexpected small chunk_start");
                    const std::size_t chunk_start_idx = chunk_start - start_offset;

                    const std::size_t chunk_end_idx = std::min(chunk_start_idx + chunk_width, new_child_scalars.size());

                    CHECK_AND_ASSERT_THROW_MES(chunk_end_idx > chunk_start_idx, "unexpected large chunk_start_idx");
                    const std::size_t chunk_size = chunk_end_idx - chunk_start_idx;

                    hash_next_chunk(curve, chunk_start_idx, new_child_scalars, chunk_size, hash_out);
                }
            },
            true
        );
    }

    CHECK_AND_ASSERT_THROW_MES(waiter.wait(), "failed to hash chunks");

    return parents_out;
};
//----------------------------------------------------------------------------------------------------------------------
static GrowLayerInstructions get_grow_layer_instructions(const uint64_t old_total_children,
    const uint64_t new_total_children,
    const std::size_t parent_chunk_width,
    const bool last_child_will_change)
{
    // 1. Check pre-conditions on total number of children
    // - If there's only 1 old child, it must be the old root, and we must be setting a new parent layer after old root
    const bool setting_next_layer_after_old_root = old_total_children == 1;
    if (setting_next_layer_after_old_root)
    {
        CHECK_AND_ASSERT_THROW_MES(new_total_children > old_total_children,
            "new_total_children must be > old_total_children when setting next layer after old root");
    }
    else
    {
        CHECK_AND_ASSERT_THROW_MES(new_total_children >= old_total_children,
            "new_total_children must be >= old_total_children");
    }

    // 2. Calculate old and new total number of parents using totals for children
    // If there's only 1 child, then it must be the old root and thus it would have no old parents
    const uint64_t old_total_parents = old_total_children > 1
        ? (1 + ((old_total_children - 1) / parent_chunk_width))
        : 0;
    const uint64_t new_total_parents = 1 + ((new_total_children - 1) / parent_chunk_width);

    // 3. Check pre-conditions on total number of parents
    CHECK_AND_ASSERT_THROW_MES(new_total_parents >= old_total_parents,
        "new_total_parents must be >= old_total_parents");
    CHECK_AND_ASSERT_THROW_MES(new_total_parents < new_total_children,
        "new_total_parents must be < new_total_children");

    if (setting_next_layer_after_old_root)
    {
        CHECK_AND_ASSERT_THROW_MES(old_total_parents == 0,
            "old_total_parents expected to be 0 when setting next layer after old root");
    }

    // 4. Set the current offset in the last chunk
    // - Note: this value starts at the last child in the last chunk, but it might need to be decremented by 1 if we're
    //   changing that last child
    std::size_t offset = old_total_parents > 0
        ? (old_total_children % parent_chunk_width)
        : 0;

    // 5. Check if the last chunk is full
    const bool last_chunk_is_full = old_total_parents > 0 && offset == 0;

    // 6. When the last child changes, we'll need to use its old value to update the parent
    // - We only care if the child has a parent, otherwise we won't need the child's old value to update the parent
    //   (since there is no parent to update)
    const bool need_old_last_child = old_total_parents > 0 && last_child_will_change;

    // 7. If we're changing the last child, we need to subtract the offset by 1 to account for that child
    if (need_old_last_child)
    {
        CHECK_AND_ASSERT_THROW_MES(old_total_children > 0, "no old children but last child is supposed to change");

        // If the chunk is full, must subtract the chunk width by 1
        offset = offset == 0 ? (parent_chunk_width - 1) : (offset - 1);
    }

    // 8. When the last parent changes, we'll need to use its old value to update itself
    const bool adding_members_to_existing_last_chunk = old_total_parents > 0 && !last_chunk_is_full
        && new_total_children > old_total_children;
    const bool need_old_last_parent                  = need_old_last_child || adding_members_to_existing_last_chunk;

    // 9. Set the next parent's start index
    uint64_t next_parent_start_index = old_total_parents;
    if (need_old_last_parent)
    {
        // If we're updating the last parent, we need to bring the starting parent index back 1
        CHECK_AND_ASSERT_THROW_MES(old_total_parents > 0, "no old parents but last parent is supposed to change1");
        --next_parent_start_index;
    }

    // Done
    MTRACE("parent_chunk_width: "                   << parent_chunk_width
        << " , old_total_children: "                << old_total_children
        << " , new_total_children: "                << new_total_children
        << " , old_total_parents: "                 << old_total_parents
        << " , new_total_parents: "                 << new_total_parents
        << " , setting_next_layer_after_old_root: " << setting_next_layer_after_old_root
        << " , need_old_last_child: "               << need_old_last_child
        << " , need_old_last_parent: "              << need_old_last_parent
        << " , start_offset: "                      << offset
        << " , next_parent_start_index: "           << next_parent_start_index);

    return GrowLayerInstructions{
            .parent_chunk_width                = parent_chunk_width,
            .old_total_parents                 = old_total_parents,
            .new_total_parents                 = new_total_parents,
            .setting_next_layer_after_old_root = setting_next_layer_after_old_root,
            .need_old_last_child               = need_old_last_child,
            .need_old_last_parent              = need_old_last_parent,
            .start_offset                      = offset,
            .next_parent_start_index           = next_parent_start_index,
        };

};
//----------------------------------------------------------------------------------------------------------------------
static GrowLayerInstructions get_leaf_layer_grow_instructions(const uint64_t old_n_leaf_tuples,
    const uint64_t new_n_leaf_tuples,
    const std::size_t leaf_tuple_size,
    const std::size_t leaf_layer_chunk_width)
{
    CHECK_AND_ASSERT_THROW_MES(leaf_tuple_size && leaf_layer_chunk_width % leaf_tuple_size == 0,
        "unexpected leaf size params");

    // The leaf layer can never be the root layer
    const bool setting_next_layer_after_old_root = false;

    const uint64_t old_total_children = old_n_leaf_tuples * leaf_tuple_size;
    const uint64_t new_total_children = (old_n_leaf_tuples + new_n_leaf_tuples) * leaf_tuple_size;

    const uint64_t old_total_parents = old_total_children > 0
        ? (1 + ((old_total_children - 1) / leaf_layer_chunk_width))
        : 0;
    const uint64_t new_total_parents = 1 + ((new_total_children - 1) / leaf_layer_chunk_width);

    CHECK_AND_ASSERT_THROW_MES(new_total_children >= old_total_children,
        "new_total_children must be >= old_total_children");
    CHECK_AND_ASSERT_THROW_MES(new_total_parents >= old_total_parents,
        "new_total_parents must be >= old_total_parents");

    // Since leaf layer is append-only, no leaf can ever change and we'll never need an old leaf
    const bool need_old_last_child = false;

    const std::size_t offset = old_total_children % leaf_layer_chunk_width;

    const bool last_chunk_is_full                    = old_total_parents > 0 && offset == 0;
    const bool adding_members_to_existing_last_chunk = old_total_parents > 0 && !last_chunk_is_full
        && new_total_children > old_total_children;
    const bool need_old_last_parent                  = adding_members_to_existing_last_chunk;

    uint64_t next_parent_start_index = old_total_parents;
    if (need_old_last_parent)
    {
        // If we're updating the last parent, we need to bring the starting parent index back 1
        CHECK_AND_ASSERT_THROW_MES(old_total_parents > 0, "No old parents but last parent is supposed to change");
        --next_parent_start_index;
    }

    MTRACE("parent_chunk_width: "                   << leaf_layer_chunk_width
        << " , old_total_children: "                << old_total_children
        << " , new_total_children: "                << new_total_children
        << " , old_total_parents: "                 << old_total_parents
        << " , new_total_parents: "                 << new_total_parents
        << " , setting_next_layer_after_old_root: " << setting_next_layer_after_old_root
        << " , need_old_last_child: "               << need_old_last_child
        << " , need_old_last_parent: "              << need_old_last_parent
        << " , start_offset: "                      << offset
        << " , next_parent_start_index: "           << next_parent_start_index);

    return GrowLayerInstructions{
            .parent_chunk_width                = leaf_layer_chunk_width,
            .old_total_parents                 = old_total_parents,
            .new_total_parents                 = new_total_parents,
            .setting_next_layer_after_old_root = setting_next_layer_after_old_root,
            .need_old_last_child               = need_old_last_child,
            .need_old_last_parent              = need_old_last_parent,
            .start_offset                      = offset,
            .next_parent_start_index           = next_parent_start_index,
        };
};
//----------------------------------------------------------------------------------------------------------------------
// Helper function used to get the next layer extension used to grow the next layer in the tree
// - for example, if we just grew the parent layer after the leaf layer, the "next layer" would be the grandparent
//   layer of the leaf layer
template<typename C_CHILD, typename C_PARENT>
static LayerExtension<C_PARENT> get_next_layer_extension(const std::unique_ptr<C_CHILD> &c_child,
    const std::unique_ptr<C_PARENT> &c_parent,
    const GrowLayerInstructions &grow_layer_instructions,
    const std::vector<typename C_CHILD::Point> &child_last_hashes,
    const std::vector<typename C_PARENT::Point> &parent_last_hashes,
    const std::vector<LayerExtension<C_CHILD>> &child_layer_extensions,
    const std::size_t active_child_idx,
    const std::size_t active_parent_idx)
{
    const auto *child_last_hash = (active_child_idx >= child_last_hashes.size())
        ? nullptr
        : &child_last_hashes[active_child_idx];

    const auto *parent_last_hash = (active_parent_idx >= parent_last_hashes.size())
        ? nullptr
        : &parent_last_hashes[active_parent_idx];

    // Pre-conditions
    CHECK_AND_ASSERT_THROW_MES(active_child_idx < child_layer_extensions.size(), "missing child layer");
    const auto &child_extension = child_layer_extensions[active_child_idx];

    if (grow_layer_instructions.setting_next_layer_after_old_root)
    {
        CHECK_AND_ASSERT_THROW_MES((active_child_idx + 1) == child_last_hashes.size(),
            "unexpected last updated child idx");
        CHECK_AND_ASSERT_THROW_MES(child_last_hash != nullptr, "missing last child when setting layer after old root");
    }

    const auto child_scalars = next_child_scalars_from_children<C_CHILD, C_PARENT>(c_child,
        grow_layer_instructions.setting_next_layer_after_old_root ? child_last_hash : nullptr,
        child_extension);

    if (grow_layer_instructions.need_old_last_parent)
        CHECK_AND_ASSERT_THROW_MES(parent_last_hash != nullptr, "missing last parent");

    typename C_PARENT::Scalar last_child_scalar;
    if (grow_layer_instructions.need_old_last_child)
    {
        CHECK_AND_ASSERT_THROW_MES(child_last_hash != nullptr, "missing last child");
        last_child_scalar = c_child->point_to_cycle_scalar(*child_last_hash);
    }

    // Do the hashing
    LayerExtension<C_PARENT> layer_extension = hash_children_chunks(
            c_parent,
            grow_layer_instructions.need_old_last_child ? &last_child_scalar : nullptr,
            grow_layer_instructions.need_old_last_parent ? parent_last_hash : nullptr,
            grow_layer_instructions.start_offset,
            grow_layer_instructions.next_parent_start_index,
            child_scalars,
            grow_layer_instructions.parent_chunk_width
        );

    CHECK_AND_ASSERT_THROW_MES((layer_extension.start_idx + layer_extension.hashes.size()) ==
        grow_layer_instructions.new_total_parents,
        "unexpected num parents extended");

    return layer_extension;
}
//----------------------------------------------------------------------------------------------------------------------
template<typename C_CHILD, typename C_PARENT>
static typename C_PARENT::Point get_chunk_hash(const std::unique_ptr<C_CHILD> &c_child,
    const std::unique_ptr<C_PARENT> &c_parent,
    const std::vector<std::vector<typename C_CHILD::Point>> &child_layers,
    const bool use_new_last_hash,
    const typename C_CHILD::Point &new_last_hash,
    std::size_t &c_idx_inout)
{
    CHECK_AND_ASSERT_THROW_MES(child_layers.size() > c_idx_inout, "high c_idx");
    const auto &layer = child_layers[c_idx_inout];

    // Collect child scalars so we can hash them
    std::vector<typename C_PARENT::Scalar> scalars;
    scalars.reserve(layer.size());

    CHECK_AND_ASSERT_THROW_MES(!layer.empty(), "empty layer");
    for (std::size_t i = 0; i < (layer.size() - 1); ++i)
        scalars.emplace_back(c_child->point_to_cycle_scalar(layer[i]));

    // Use the newly calculated hash from the preceding layer
    const auto &last_hash = use_new_last_hash ? new_last_hash : layer.back();
    scalars.emplace_back(c_child->point_to_cycle_scalar(last_hash));

    // Hash scalars
    const typename C_PARENT::Chunk chunk{scalars.data(), scalars.size()};
    const typename C_PARENT::Point hash = get_new_parent(c_parent, chunk);

    MTRACE("Hash result: " << c_parent->to_string(hash));

    ++c_idx_inout;
    return hash;
}
//----------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------
// CurveTrees public member functions
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
std::vector<typename C1::Scalar> CurveTrees<C1, C2>::flatten_leaves(std::vector<LeafTuple> &&leaves) const
{
    std::vector<typename C1::Scalar> flattened_leaves;
    flattened_leaves.reserve(leaves.size() * LEAF_TUPLE_SIZE);

    for (auto &l : leaves)
    {
        flattened_leaves.emplace_back(std::move(l.O_x));
        flattened_leaves.emplace_back(std::move(l.O_y));

        flattened_leaves.emplace_back(std::move(l.I_x));
        flattened_leaves.emplace_back(std::move(l.I_y));

        flattened_leaves.emplace_back(std::move(l.C_x));
        flattened_leaves.emplace_back(std::move(l.C_y));
    }

    return flattened_leaves;
};

// Explicit instantiation
template std::vector<Selene::Scalar> CurveTrees<Selene, Helios>::flatten_leaves(
    std::vector<LeafTuple> &&leaves) const;
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
typename CurveTrees<C1, C2>::TreeExtension CurveTrees<C1, C2>::get_tree_extension(
    const uint64_t old_n_leaf_tuples,
    const LastHashes &existing_last_hashes,
    std::vector<std::vector<FcmpPpOutput>> &&new_outputs) const
{
    TreeExtension tree_extension;
    tree_extension.leaves.start_idx = old_n_leaf_tuples;

    CHECK_AND_ASSERT_THROW_MES((existing_last_hashes.c1_last_hashes.size() + existing_last_hashes.c2_last_hashes.size())
        == this->n_layers(old_n_leaf_tuples), "unexpected number of last hashes");

    if (new_outputs.empty())
        return tree_extension;

    // WARNING: order on new_outputs MATTERS
    for (auto &unsorted_outputs : new_outputs)
    {
        tree_extension.leaves.tuples.insert(tree_extension.leaves.tuples.end(),
            std::make_move_iterator(unsorted_outputs.begin()),
            std::make_move_iterator(unsorted_outputs.end()));
    }

    // Convert sorted outputs into leaf tuples, place each element of each leaf tuple in a flat vector to be hashed,
    // and place the outputs in a tree extension struct for insertion into the db. We ignore invalid outputs, since
    // they cannot be inserted to the tree.
    std::vector<typename C1::Scalar> flattened_leaves;
    this->outputs_to_leaves(tree_extension.leaves.tuples, flattened_leaves);

    if (flattened_leaves.empty())
        return tree_extension;

    TIME_MEASURE_START(hashing_leaves);

    MTRACE("Getting extension for layer 0");
    auto grow_layer_instructions = get_leaf_layer_grow_instructions(
        old_n_leaf_tuples,
        tree_extension.leaves.tuples.size(),
        LEAF_TUPLE_SIZE,
        m_leaf_layer_chunk_width);

    if (grow_layer_instructions.need_old_last_parent)
        CHECK_AND_ASSERT_THROW_MES(!existing_last_hashes.c1_last_hashes.empty(), "missing last c1 parent");

    // Hash the leaf layer
    auto leaf_parents = hash_children_chunks(m_c1,
            nullptr, // We never need the old last child from leaf layer because the leaf layer is always append-only
            grow_layer_instructions.need_old_last_parent ? &existing_last_hashes.c1_last_hashes[0] : nullptr,
            grow_layer_instructions.start_offset,
            grow_layer_instructions.next_parent_start_index,
            flattened_leaves,
            m_leaf_layer_chunk_width
        );
    TIME_MEASURE_FINISH(hashing_leaves);

    CHECK_AND_ASSERT_THROW_MES(
        (leaf_parents.start_idx + leaf_parents.hashes.size()) == grow_layer_instructions.new_total_parents,
        "unexpected num leaf parents extended");

    tree_extension.c1_layer_extensions.emplace_back(std::move(leaf_parents));

    // Alternate between hashing c1 children, c2 children, c1, c2, ...
    bool parent_is_c2 = true;

    std::size_t c1_last_idx = 0;
    std::size_t c2_last_idx = 0;
    TIME_MEASURE_START(hashing_layers);
    while (grow_layer_instructions.new_total_parents > 1)
    {
        MTRACE("Getting extension for layer " << (c1_last_idx + c2_last_idx + 1));

        const uint64_t new_total_children = grow_layer_instructions.new_total_parents;

        grow_layer_instructions = this->set_next_layer_extension(
                grow_layer_instructions,
                parent_is_c2,
                existing_last_hashes,
                c1_last_idx,
                c2_last_idx,
                tree_extension
            );

        // Sanity check to make sure we're making progress to exit the while loop
        CHECK_AND_ASSERT_THROW_MES(grow_layer_instructions.new_total_parents < new_total_children,
            "expect fewer parents than children in every layer");

        parent_is_c2 = !parent_is_c2;
    }
    TIME_MEASURE_FINISH(hashing_layers);

    m_hash_leaves_ms += hashing_leaves;
    m_hash_layers_ms += hashing_layers;

    LOG_PRINT_L2("Total time spent hashing leaves: " << m_hash_leaves_ms / 1000
        << " , hashing layers: "              << m_hash_layers_ms / 1000);

    return tree_extension;
};

// Explicit instantiation
template CurveTrees<Selene, Helios>::TreeExtension CurveTrees<Selene, Helios>::get_tree_extension(
    const uint64_t old_n_leaf_tuples,
    const LastHashes &existing_last_hashes,
    std::vector<std::vector<FcmpPpOutput>> &&new_outputs) const;
//----------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------
// CurveTrees private member functions
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
void CurveTrees<C1, C2>::outputs_to_leaves(const std::vector<FcmpPpOutput> &new_outputs,
    std::vector<typename C1::Scalar> &flattened_leaves_out) const
{
    flattened_leaves_out.clear();

    tools::threadpool& tpool = tools::threadpool::getInstanceForCompute();
    tools::threadpool::waiter waiter(tpool);
    const std::size_t n_threads = std::max<std::size_t>(1, tpool.get_max_concurrency());

    TIME_MEASURE_START(convert_valid_leaves);
    // Multithread de-compress leaves
    flattened_leaves_out.resize(new_outputs.size() * LEAF_TUPLE_SIZE);
    const std::size_t LEAF_CONVERT_BATCH_SIZE = std::max<std::size_t>(1, (new_outputs.size() / n_threads));
    for (std::size_t i = 0; i < new_outputs.size(); i += LEAF_CONVERT_BATCH_SIZE)
    {
        const std::size_t end = std::min(i + LEAF_CONVERT_BATCH_SIZE, new_outputs.size());
        tpool.submit(&waiter,
                [
                    &new_outputs,
                    &flattened_leaves_out,
                    i,
                    end
                ]()
                {
                    for (std::size_t j = i; j < end; ++j)
                    {
                        const auto &output_pair = new_outputs.at(j);
                        CHECK_AND_ASSERT_THROW_MES(false, "Unimplemented, uncomment below once implemented w/ fcmp++-384");
                        // CHECK_AND_ASSERT_THROW_MES(!fcmp_pp::output_to_tuple(output.output_pubkey, output.commitment),
                        //     "Failed to get tuple from output");
                    }
                },
                true
            );
    }

    CHECK_AND_ASSERT_THROW_MES(waiter.wait(), "failed to convert outputs to ed derivatives");
    TIME_MEASURE_FINISH(convert_valid_leaves);

    m_convert_valid_leaves_ms += convert_valid_leaves;

    LOG_PRINT_L2("Total time spent converting valid leaves: " << m_convert_valid_leaves_ms / 1000);
}
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
GrowLayerInstructions CurveTrees<C1, C2>::set_next_layer_extension(
    const GrowLayerInstructions &prev_layer_instructions,
    const bool parent_is_c2,
    const LastHashes &last_hashes,
    std::size_t &c1_last_idx_inout,
    std::size_t &c2_last_idx_inout,
    TreeExtension &tree_extension_inout) const
{
    const auto &c1_last_hashes = last_hashes.c1_last_hashes;
    const auto &c2_last_hashes = last_hashes.c2_last_hashes;

    auto &c1_layer_extensions_out = tree_extension_inout.c1_layer_extensions;
    auto &c2_layer_extensions_out = tree_extension_inout.c2_layer_extensions;

    const std::size_t parent_chunk_width = parent_is_c2 ? m_c2_width : m_c1_width;

    const auto grow_layer_instructions = get_grow_layer_instructions(
            prev_layer_instructions.old_total_parents,
            prev_layer_instructions.new_total_parents,
            parent_chunk_width,
            prev_layer_instructions.need_old_last_parent
        );

    if (parent_is_c2)
    {
        auto c2_layer_extension = get_next_layer_extension<C1, C2>(
                m_c1,
                m_c2,
                grow_layer_instructions,
                c1_last_hashes,
                c2_last_hashes,
                c1_layer_extensions_out,
                c1_last_idx_inout,
                c2_last_idx_inout
            );

        c2_layer_extensions_out.emplace_back(std::move(c2_layer_extension));
        ++c1_last_idx_inout;
    }
    else
    {
        auto c1_layer_extension = get_next_layer_extension<C2, C1>(
                m_c2,
                m_c1,
                grow_layer_instructions,
                c2_last_hashes,
                c1_last_hashes,
                c2_layer_extensions_out,
                c2_last_idx_inout,
                c1_last_idx_inout
            );

        c1_layer_extensions_out.emplace_back(std::move(c1_layer_extension));
        ++c2_last_idx_inout;
    }

    return grow_layer_instructions;
};
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
std::vector<uint64_t> CurveTrees<C1, C2>::n_elems_per_layer(const uint64_t n_leaf_tuples) const
{
    std::vector<uint64_t> n_elems_per_layer;
    if (n_leaf_tuples == 0)
        return n_elems_per_layer;

    uint64_t n_children = n_leaf_tuples;
    bool parent_is_c1 = true;
    do
    {
        const std::size_t parent_chunk_width = parent_is_c1 ? m_c1_width : m_c2_width;
        const uint64_t n_parents = ((n_children - 1) / parent_chunk_width) + 1;
        n_elems_per_layer.push_back(n_parents);
        n_children = n_parents;
        parent_is_c1 = !parent_is_c1;
    }
    while (n_children > 1);

    return n_elems_per_layer;
}

// Explicit instantiation
template std::vector<uint64_t> CurveTrees<Selene, Helios>::n_elems_per_layer(const uint64_t n_leaf_tuples) const;
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
std::size_t CurveTrees<C1, C2>::n_layers(const uint64_t n_leaf_tuples) const
{
    return this->n_elems_per_layer(n_leaf_tuples).size();
}

// Explicit instantiation
template std::size_t CurveTrees<Selene, Helios>::n_layers(const uint64_t n_leaf_tuples) const;
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
PathIndexes CurveTrees<C1, C2>::get_path_indexes(const uint64_t n_leaf_tuples, const uint64_t leaf_tuple_idx) const
{
    PathIndexes path_indexes_out;

    MTRACE("Getting path indexes for leaf_tuple_idx: " << leaf_tuple_idx << " , n_leaf_tuples: " << n_leaf_tuples);

    const auto child_chunk_indexes = this->get_child_chunk_indexes(n_leaf_tuples, leaf_tuple_idx);
    if (child_chunk_indexes.empty())
        return path_indexes_out;

    const auto n_elems_per_layer = this->n_elems_per_layer(n_leaf_tuples);
    CHECK_AND_ASSERT_THROW_MES(child_chunk_indexes.size() == (n_elems_per_layer.size() + 1),
        "size mismatch n elems per layer <> child_chunk_indexes");

    // Set the leaf range
    {
        const std::size_t parent_chunk_width = m_c1_width;

        const uint64_t n_children = n_leaf_tuples;
        const uint64_t start_range = child_chunk_indexes.front() * parent_chunk_width;
        const uint64_t end_range = std::min(n_children, start_range + parent_chunk_width);

        path_indexes_out.leaf_range = { start_range, end_range };
    }

    // Set ranges on layers above
    bool parent_is_c2 = true;
    for (std::size_t i = 0; i < n_elems_per_layer.size(); ++i)
    {
        const std::size_t parent_chunk_width = parent_is_c2 ? m_c2_width : m_c1_width;

        const uint64_t child_chunk_idx = child_chunk_indexes[i + 1];
        const uint64_t n_children = n_elems_per_layer[i];

        const uint64_t start_range = child_chunk_idx * parent_chunk_width;
        const uint64_t end_range = std::min(n_children, start_range + parent_chunk_width);

        MTRACE("start_range: "           << start_range
            << " , end_range: "          << end_range
            << " , parent_chunk_width: " << parent_chunk_width
            << " , n_children: "         << n_children);

        path_indexes_out.layers.emplace_back(PathIndexes::Range{start_range, end_range});

        parent_is_c2 = !parent_is_c2;
    }

    return path_indexes_out;
}

// Explicit instantiation
template PathIndexes CurveTrees<Selene, Helios>::get_path_indexes(const uint64_t n_leaf_tuples,
    const uint64_t leaf_tuple_idx) const;
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
std::vector<uint64_t> CurveTrees<C1, C2>::get_child_chunk_indexes(const uint64_t n_leaf_tuples,
    const uint64_t leaf_tuple_idx) const
{
    std::vector<uint64_t> child_chunk_indexes_out;
    if (n_leaf_tuples <= leaf_tuple_idx)
        return child_chunk_indexes_out;

    const std::size_t n_layers = this->n_layers(n_leaf_tuples);

    bool parent_is_c1 = true;
    uint64_t child_idx = leaf_tuple_idx;
    for (std::size_t i = 0; i < n_layers; ++i)
    {
        const std::size_t parent_chunk_width = parent_is_c1 ? m_c1_width : m_c2_width;
        const uint64_t child_chunk_idx = child_idx / parent_chunk_width;

        child_chunk_indexes_out.push_back(child_chunk_idx);

        child_idx = child_chunk_idx;
        parent_is_c1 = !parent_is_c1;
    }

    // Add a 0 for the root (it's its layer above's 0-index child)
    child_chunk_indexes_out.push_back(0);

    return child_chunk_indexes_out;
}

// Explicit instantiation
template std::vector<uint64_t> CurveTrees<Selene, Helios>::get_child_chunk_indexes(const uint64_t n_leaf_tuples,
    const uint64_t leaf_tuple_idx) const;
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
typename CurveTrees<C1, C2>::LastHashes CurveTrees<C1, C2>::tree_edge_to_last_hashes(
    const std::vector<crypto::ec_point_384> &tree_edge) const
{
    typename CurveTrees<C1, C2>::LastHashes last_hashes;

    bool parent_is_c1 = true;
    for (const auto &last_hash : tree_edge)
    {
        if (parent_is_c1)
            last_hashes.c1_last_hashes.push_back(m_c1->from_bytes(last_hash));
        else
            last_hashes.c2_last_hashes.push_back(m_c2->from_bytes(last_hash));
        parent_is_c1 = !parent_is_c1;
    }

    return last_hashes;
}

// Explicit instantiation
template CurveTrees<Selene, Helios>::LastHashes CurveTrees<Selene, Helios>::tree_edge_to_last_hashes(
    const std::vector<crypto::ec_point_384> &tree_edge) const;
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
CompressedTreeExtension CurveTrees<C1, C2>::compress_tree_extension(
    typename CurveTrees<C1, C2>::TreeExtension &&tree_extension) const
{
    std::vector<CompressedLayerExtension> layer_extensions;
    const std::size_t n_layers = tree_extension.c1_layer_extensions.size() + tree_extension.c2_layer_extensions.size();
    layer_extensions.reserve(n_layers);

    bool parent_is_c1 = true;
    std::size_t c1_idx = 0, c2_idx = 0;
    for (std::size_t i = 0; i < n_layers; ++i)
    {
        if (parent_is_c1)
        {
            const auto &c1_layer_ext = tree_extension.c1_layer_extensions.at(c1_idx);

            std::vector<crypto::ec_point_384> hashes;
            hashes.reserve(c1_layer_ext.hashes.size());
            for (const auto &h : c1_layer_ext.hashes)
                hashes.emplace_back(m_c1->to_bytes(h));

            layer_extensions.emplace_back(fcmp_pp::CompressedLayerExtension{
                    .start_idx                 = c1_layer_ext.start_idx,
                    .update_existing_last_hash = c1_layer_ext.update_existing_last_hash,
                    .hashes                    = std::move(hashes)
                });

            ++c1_idx;
        }
        else
        {
            const auto &c2_layer_ext = tree_extension.c2_layer_extensions.at(c2_idx);

            std::vector<crypto::ec_point_384> hashes;
            hashes.reserve(c2_layer_ext.hashes.size());
            for (const auto &h : c2_layer_ext.hashes)
                hashes.emplace_back(m_c2->to_bytes(h));

            layer_extensions.emplace_back(fcmp_pp::CompressedLayerExtension{
                    .start_idx                 = c2_layer_ext.start_idx,
                    .update_existing_last_hash = c2_layer_ext.update_existing_last_hash,
                    .hashes                    = std::move(hashes)
                });

            ++c2_idx;
        }

        parent_is_c1 = !parent_is_c1;
    }

    return CompressedTreeExtension{
            .leaves = std::move(tree_extension.leaves),
            .layer_extensions = std::move(layer_extensions)
        };
}

// Explicit instantiation
template CompressedTreeExtension CurveTrees<Selene, Helios>::compress_tree_extension(
    typename CurveTrees<Selene, Helios>::TreeExtension &&tree_ext) const;
//----------------------------------------------------------------------------------------------------------------------
template<>
TreeRootShared CurveTrees<Selene, Helios>::get_tree_root_from_bytes(const std::size_t n_layers,
    const crypto::ec_point_384 &tree_root) const
{
    if (n_layers == 0)
        return nullptr;

    if ((n_layers % 2) == 0)
        return fcmp_pp::helios_tree_root(m_c2->from_bytes(tree_root));
    else
        return fcmp_pp::selene_tree_root(m_c1->from_bytes(tree_root));
}
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
std::vector<crypto::ec_point_384> CurveTrees<C1, C2>::calc_hashes_from_path(
    const typename CurveTrees<C1, C2>::Path &path,
    const bool replace_last_hash) const
{
    std::vector<typename C1::Point> c1_hashes;
    std::vector<typename C2::Point> c2_hashes;

    // Cleaner refs
    const auto &leaves = path.leaves;
    const auto &c1_layers = path.c1_layers;
    const auto &c2_layers = path.c2_layers;

    const std::size_t n_layers = c1_layers.size() + c2_layers.size();
    c1_hashes.reserve(1 + c1_layers.size());
    c2_hashes.reserve(c2_layers.size());

    // Initial checks
    CHECK_AND_ASSERT_THROW_MES(!leaves.empty(),             "empty leaves");
    CHECK_AND_ASSERT_THROW_MES(!c1_layers.empty(),          "empty c1 layers");
    CHECK_AND_ASSERT_THROW_MES(leaves.size() <= m_c1_width, "too many leaves");

    {
        MTRACE("Hashing leaves");

        // Collect leaves so we can hash them
        std::vector<typename C1::Scalar> leaf_scalars;
        leaf_scalars.reserve(leaves.size() * LEAF_TUPLE_SIZE);
        for (auto &l : leaves)
        {
            CHECK_AND_ASSERT_THROW_MES(false, "calc_hashes_from_path: implement below for fcmp++-stage");
            // auto leaf_tuple = output_tuple_to_leaf_tuple(l);
            // leaf_scalars.emplace_back(std::move(leaf_tuple.O_x));
            // leaf_scalars.emplace_back(std::move(leaf_tuple.O_y));

            // leaf_scalars.emplace_back(std::move(leaf_tuple.I_x));
            // leaf_scalars.emplace_back(std::move(leaf_tuple.I_y));

            // leaf_scalars.emplace_back(std::move(leaf_tuple.C_x));
            // leaf_scalars.emplace_back(std::move(leaf_tuple.C_y));
        }

        // Hash the leaf chunk
        const typename C1::Chunk leaf_chunk{leaf_scalars.data(), leaf_scalars.size()};
        const typename C1::Point leaf_parent_hash = get_new_parent<C1>(m_c1, leaf_chunk);

        c1_hashes.push_back(leaf_parent_hash);
        MTRACE("c1 hash result: " << m_c1->to_string(c1_hashes.back()));
    }

    // Continue hashing every layer chunk until there are no more layers
    std::size_t c1_idx = 0, c2_idx = 0;
    for (std::size_t i = 1; i < n_layers; ++i)
    {
        MTRACE("Hashing layer " << i);
        if (c1_idx == c2_idx /*c2 parent*/)
        {
            auto hash = get_chunk_hash(m_c1, m_c2, c1_layers, replace_last_hash, c1_hashes.back(), c1_idx);
            c2_hashes.emplace_back(std::move(hash));
        }
        else
        {
            auto hash = get_chunk_hash(m_c2, m_c1, c2_layers, replace_last_hash, c2_hashes.back(), c2_idx);
            c1_hashes.emplace_back(std::move(hash));
        }
    }

    // Collect hashes
    std::vector<crypto::ec_point_384> hashes;
    hashes.reserve(n_layers);
    c1_idx = 0, c2_idx = 0;
    for (std::size_t i = 0; i < n_layers; ++i)
    {
        if (c1_idx == c2_idx /*c1 parent*/)
            hashes.emplace_back(m_c1->to_bytes(c1_hashes[c1_idx++]));
        else
            hashes.emplace_back(m_c2->to_bytes(c2_hashes[c2_idx++]));
    }

    return hashes;
}

// Explicit instantiation
template std::vector<crypto::ec_point_384> CurveTrees<Selene, Helios>::calc_hashes_from_path(
    const typename CurveTrees<Selene, Helios>::Path &path,
    const bool replace_last_hash) const;
//----------------------------------------------------------------------------------------------------------------------
template<typename C1, typename C2>
typename CurveTrees<C1, C2>::TreeExtension CurveTrees<C1, C2>::path_to_tree_extension(const CompressedPath &path,
    const PathIndexes &path_idxs) const
{
    typename CurveTrees<C1, C2>::TreeExtension tree_extension;
    tree_extension.leaves = ContiguousLeaves{
            .start_idx = path_idxs.leaf_range.first,
            .tuples    = path.leaves.to_outputs_vec()
        };

    uint8_t layer_idx = 0;
    bool parent_is_c1 = true;
    for (const auto &chunk : path.layer_chunks)
    {
        // Get the start indexes and expected size of the last chunk
        const auto &idx_range = path_idxs.layers.at(layer_idx);
        const uint64_t start_idx = idx_range.first;
        const uint64_t end_idx = idx_range.second;

        CHECK_AND_ASSERT_THROW_MES(end_idx > start_idx,
            "path_to_tree_extension: unexpected end_idx <= start_idx");
        CHECK_AND_ASSERT_THROW_MES(chunk.elems.size() == (end_idx - start_idx),
            "path_to_tree_extension: size mismatch last chunk");

        if (parent_is_c1)
        {
            LayerExtension<C1> layer_ext;
            layer_ext.start_idx = start_idx;
            layer_ext.update_existing_last_hash = false;
            for (const auto &child : chunk.elems)
                layer_ext.hashes.emplace_back(m_c1->from_bytes(child));
            tree_extension.c1_layer_extensions.emplace_back(std::move(layer_ext));
        }
        else
        {
            LayerExtension<C2> layer_ext;
            layer_ext.start_idx = start_idx;
            layer_ext.update_existing_last_hash = false;
            for (const auto &child : chunk.elems)
                layer_ext.hashes.emplace_back(m_c2->from_bytes(child));
            tree_extension.c2_layer_extensions.emplace_back(std::move(layer_ext));
        }

        ++layer_idx;
        parent_is_c1 = !parent_is_c1;
    }

    return tree_extension;
}

// Explicit instantiation
template CurveTrees<Selene, Helios>::TreeExtension CurveTrees<Selene, Helios>::path_to_tree_extension(
    const CompressedPath &path,
    const PathIndexes &path_idxs) const;
//----------------------------------------------------------------------------------------------------------------------
} //namespace curve_trees
} //namespace fcmp_pp
