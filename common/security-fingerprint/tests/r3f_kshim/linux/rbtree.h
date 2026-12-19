/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _R3F_SHIM_RBTREE_H
#define _R3F_SHIM_RBTREE_H

#include <stddef.h>
#include <stdint.h>

#define RB_RED   0
#define RB_BLACK 1

struct rb_node {
    struct rb_node *rb_parent;
    int             rb_color;
    struct rb_node *rb_right;
    struct rb_node *rb_left;
};

struct rb_root {
    struct rb_node *rb_node;
};

#define RB_ROOT ((struct rb_root){ NULL })
#define rb_entry(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))

static inline void rb_link_node(struct rb_node *node, struct rb_node *parent,
                                struct rb_node **rb_link) {
    node->rb_parent = parent;
    node->rb_color = RB_RED;
    node->rb_left = NULL;
    node->rb_right = NULL;
    *rb_link = node;
}

static inline void r3f_rb_rotate_left(struct rb_node *x, struct rb_root *root) {
    struct rb_node *y = x->rb_right;
    x->rb_right = y->rb_left;
    if (y->rb_left) y->rb_left->rb_parent = x;
    y->rb_parent = x->rb_parent;
    if (!x->rb_parent) root->rb_node = y;
    else if (x == x->rb_parent->rb_left) x->rb_parent->rb_left = y;
    else x->rb_parent->rb_right = y;
    y->rb_left = x;
    x->rb_parent = y;
}

static inline void r3f_rb_rotate_right(struct rb_node *y, struct rb_root *root) {
    struct rb_node *x = y->rb_left;
    y->rb_left = x->rb_right;
    if (x->rb_right) x->rb_right->rb_parent = y;
    x->rb_parent = y->rb_parent;
    if (!y->rb_parent) root->rb_node = x;
    else if (y == y->rb_parent->rb_right) y->rb_parent->rb_right = x;
    else y->rb_parent->rb_left = x;
    x->rb_right = y;
    y->rb_parent = x;
}

static inline void rb_insert_color(struct rb_node *node, struct rb_root *root) {
    struct rb_node *parent, *gparent;
    while ((parent = node->rb_parent) != NULL && parent->rb_color == RB_RED) {
        gparent = parent->rb_parent;
        if (parent == gparent->rb_left) {
            struct rb_node *uncle = gparent->rb_right;
            if (uncle && uncle->rb_color == RB_RED) {
                uncle->rb_color = RB_BLACK;
                parent->rb_color = RB_BLACK;
                gparent->rb_color = RB_RED;
                node = gparent;
            } else {
                if (parent->rb_right == node) {
                    r3f_rb_rotate_left(parent, root);
                    struct rb_node *tmp = parent;
                    parent = node;
                    node = tmp;
                }
                parent->rb_color = RB_BLACK;
                gparent->rb_color = RB_RED;
                r3f_rb_rotate_right(gparent, root);
            }
        } else {
            struct rb_node *uncle = gparent->rb_left;
            if (uncle && uncle->rb_color == RB_RED) {
                uncle->rb_color = RB_BLACK;
                parent->rb_color = RB_BLACK;
                gparent->rb_color = RB_RED;
                node = gparent;
            } else {
                if (parent->rb_left == node) {
                    r3f_rb_rotate_right(parent, root);
                    struct rb_node *tmp = parent;
                    parent = node;
                    node = tmp;
                }
                parent->rb_color = RB_BLACK;
                gparent->rb_color = RB_RED;
                r3f_rb_rotate_left(gparent, root);
            }
        }
    }
    root->rb_node->rb_color = RB_BLACK;
}

static inline void r3f_rb_erase_color(struct rb_node *node, struct rb_node *parent,
                                      struct rb_root *root) {
    struct rb_node *other;
    while ((!node || node->rb_color == RB_BLACK) && node != root->rb_node) {
        if (parent->rb_left == node) {
            other = parent->rb_right;
            if (other->rb_color == RB_RED) {
                other->rb_color = RB_BLACK;
                parent->rb_color = RB_RED;
                r3f_rb_rotate_left(parent, root);
                other = parent->rb_right;
            }
            if ((!other->rb_left || other->rb_left->rb_color == RB_BLACK) &&
                (!other->rb_right || other->rb_right->rb_color == RB_BLACK)) {
                other->rb_color = RB_RED;
                node = parent;
                parent = node->rb_parent;
            } else {
                if (!other->rb_right || other->rb_right->rb_color == RB_BLACK) {
                    if (other->rb_left) other->rb_left->rb_color = RB_BLACK;
                    other->rb_color = RB_RED;
                    r3f_rb_rotate_right(other, root);
                    other = parent->rb_right;
                }
                other->rb_color = parent->rb_color;
                parent->rb_color = RB_BLACK;
                if (other->rb_right) other->rb_right->rb_color = RB_BLACK;
                r3f_rb_rotate_left(parent, root);
                node = root->rb_node;
                break;
            }
        } else {
            other = parent->rb_left;
            if (other->rb_color == RB_RED) {
                other->rb_color = RB_BLACK;
                parent->rb_color = RB_RED;
                r3f_rb_rotate_right(parent, root);
                other = parent->rb_left;
            }
            if ((!other->rb_left || other->rb_left->rb_color == RB_BLACK) &&
                (!other->rb_right || other->rb_right->rb_color == RB_BLACK)) {
                other->rb_color = RB_RED;
                node = parent;
                parent = node->rb_parent;
            } else {
                if (!other->rb_left || other->rb_left->rb_color == RB_BLACK) {
                    if (other->rb_right) other->rb_right->rb_color = RB_BLACK;
                    other->rb_color = RB_RED;
                    r3f_rb_rotate_left(other, root);
                    other = parent->rb_left;
                }
                other->rb_color = parent->rb_color;
                parent->rb_color = RB_BLACK;
                if (other->rb_left) other->rb_left->rb_color = RB_BLACK;
                r3f_rb_rotate_right(parent, root);
                node = root->rb_node;
                break;
            }
        }
    }
    if (node) node->rb_color = RB_BLACK;
}

static inline void rb_erase(struct rb_node *node, struct rb_root *root) {
    struct rb_node *child, *parent;
    int color;
    if (!node->rb_left) {
        child = node->rb_right;
        parent = node->rb_parent;
        color = node->rb_color;
        if (child) child->rb_parent = parent;
        if (parent) {
            if (parent->rb_left == node) parent->rb_left = child;
            else parent->rb_right = child;
        } else root->rb_node = child;
    } else if (!node->rb_right) {
        child = node->rb_left;
        parent = node->rb_parent;
        color = node->rb_color;
        child->rb_parent = parent;
        if (parent) {
            if (parent->rb_left == node) parent->rb_left = child;
            else parent->rb_right = child;
        } else root->rb_node = child;
    } else {
        struct rb_node *old = node;
        node = node->rb_right;
        while (node->rb_left) node = node->rb_left;
        if (old->rb_parent) {
            if (old->rb_parent->rb_left == old) old->rb_parent->rb_left = node;
            else old->rb_parent->rb_right = node;
        } else root->rb_node = node;
        child = node->rb_right;
        parent = node->rb_parent;
        color = node->rb_color;
        if (parent == old) {
            parent = node;
        } else {
            if (child) child->rb_parent = parent;
            parent->rb_left = child;
            node->rb_right = old->rb_right;
            old->rb_right->rb_parent = node;
        }
        node->rb_parent = old->rb_parent;
        node->rb_color = old->rb_color;
        node->rb_left = old->rb_left;
        old->rb_left->rb_parent = node;
    }
    if (color == RB_BLACK) r3f_rb_erase_color(child, parent, root);
}

static inline struct rb_node *rb_first(const struct rb_root *root) {
    struct rb_node *n = root->rb_node;
    if (!n) return NULL;
    while (n->rb_left) n = n->rb_left;
    return n;
}

#endif
