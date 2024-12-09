from flask import Blueprint, render_template, flash, url_for, redirect, request
from config import db, Post, roles_required, logger
from posts.forms import PostForm
from sqlalchemy import desc
from flask_login import current_user, login_required

posts_bp = Blueprint('posts', __name__, template_folder='template')

@posts_bp.route('/create', methods=('GET', 'POST'))
@login_required
@roles_required('end_user')
def create():
    form = PostForm()

    if form.validate_on_submit():
        new_post = Post(userid=current_user.get_id(), title=form.title.data, body=form.body.data)

        db.session.add(new_post)
        db.session.commit()

        flash('Post created', category='success')
        logger.warning('[User: {}, Role: {}, Post: {}, IP: {}] Post Created'.format(
            current_user.email, current_user.role, new_post.id, request.remote_addr))
        return redirect(url_for('posts.posts'))

    return render_template('posts/create.html', form=form)


@posts_bp.route('/posts')
@login_required
@roles_required('end_user')
def posts():
    all_posts = Post.query.order_by(desc('id')).all()
    for post in all_posts:
        userCipher = post.user.storedCipher()
        post.title = userCipher.decrypt(post.title.encode()).decode()
        post.body = userCipher.decrypt(post.body.encode()).decode()
    return render_template('posts/posts.html', posts=all_posts)


@posts_bp.route('/<int:id>/update', methods=('GET', 'POST'))
@login_required
@roles_required('end_user')
def update(id):
    post_to_update = Post.query.filter_by(id=id).first()
    if current_user.get_id() != str(post_to_update.userid):
        flash('You are not authorised to update this post.', category='danger')
        return redirect(url_for('posts.posts'))

    if not post_to_update:
        return redirect(url_for('posts.posts'))

    post_to_update.decryptPost()

    form = PostForm()

    if form.validate_on_submit():
        post_to_update.encryptPost(form.title.data, form.body.data)

        flash('Post updated', category='success')
        logger.warning('[User: {}, Role: {}, Post: {}, Author: {}, IP: {}] Post Update'.format(
            current_user.email, current_user.role, post_to_update.id, post_to_update.user.email,
            request.remote_addr))
        return redirect(url_for('posts.posts'))

    form.title.data = post_to_update.title
    form.body.data = post_to_update.body

    return render_template('posts/update.html', form=form)


@posts_bp.route('/<int:id>/delete')
@login_required
@roles_required('end_user')
def delete(id):
    if current_user.get_id() != str(Post.query.filter_by(id=id).first().userid):
        flash('You are not authorised to delete this post.', category='danger')
        return redirect(url_for('posts.posts'))

    post = Post.query.filter_by(id=id).first()
    logger.warning('[User: {}, Role: {}, Post: {}, Author: {}, IP: {}] Post Deletion'.format(
        current_user.email, current_user.role, post.id, post.user.email, request.remote_addr))

    Post.query.filter_by(id=id).delete()
    db.session.commit()

    flash('Post deleted', category='success')
    return redirect(url_for('posts.posts'))
